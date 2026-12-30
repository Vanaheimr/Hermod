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
    /// The server side of the TLS 1.3 handshake for QUIC (RFC 8446 + RFC 9001). Chooses a group from the
    /// client's key shares (default preference X25519, then P-256) and sends a HelloRetryRequest when the
    /// client offers no matching key share but a matching supported_group. Produces
    /// ServerHello → EncryptedExtensions → Certificate → CertificateVerify (signed) → Finished and
    /// verifies the client Finished.
    /// </summary>
    public sealed class TlsServerHandshake : ITlsHandshake
    {
        private enum State { New, WaitClientHello2, WaitClientFinished, Complete }

        private readonly ServerCertificate _certificate;
        private readonly byte[] _quicTransportParameters;
        private readonly IReadOnlyList<NamedGroup> _preferredGroups;
        private readonly Queue<(EncryptionLevel Level, byte[] Data)> _outgoing = new();
        private readonly Dictionary<EncryptionLevel, List<byte>> _recvBuffers = new();

        private State _state = State.New;
        private KeySchedule? _ks;
        private Transcript? _transcript;
        private byte[] _clientHello1 = [];
        private NamedGroup _requestedGroup;
        private byte[] _transcriptThroughServerFinished = [];
        private byte[]? _exporterMasterSecret; // exporter_master_secret (RFC 8446 §7.1) for §7.5 exports

        private readonly IReadOnlyList<CipherSuite> _preferredCipherSuites;
        private CipherSuite _cipherSuite = CipherSuite.Aes128GcmSha256;

        // Session resumption (RFC 8446 §2.2): optional ticket store. When set, the server accepts
        // valid PSK offers and issues new tickets after the handshake.
        private readonly ServerResumptionCache? _resumptionCache;
        private readonly uint _ticketLifetimeSeconds;
        private readonly uint _maxEarlyDataSize;
        private bool _pskAccepted;
        private byte[] _selectedPsk = [];
        private bool _newTicketIssued;

        // 0-RTT (RFC 8446 §2.3): accepted early_data + the early secret needed to read the 0-RTT packets.
        private byte[]? _earlyTrafficSecret;

        // Optional key log (NSS format) for Wireshark; null = off. See KeyLog for the security note.
        private readonly KeyLog? _keyLog;

        // Client authentication (RFC 8446 §4.3.2). Null = never ask, which stays the default.
        private readonly ClientCertificateOptions? _clientCertificate;
        private bool _certificateRequestSent;
        private List<byte[]>? _clientCertChain;
        private string? _clientCertFailure;
        private TlsAlert _clientCertFailureAlert = TlsAlert.BadCertificate;

        // Raw public keys (RFC 7250): the certificate types chosen from what the ClientHello offers,
        // and whether the choice is said in EncryptedExtensions - it is not where the client did not
        // offer the extension, and not where X.509 is shown to a client as it always was.
        private bool _sendServerCertificateType;
        private bool _sendClientCertificateType;

        // Encrypted Client Hello in shared mode (RFC 9849 §7): the keys, and - once a ClientHelloInner
        // was decrypted - the configuration and cipher suite it was for and the HPKE context, which
        // opens the second one after a HelloRetryRequest as well (§7.1.1).
        private readonly EchServerOptions? _ech;
        private Hpke? _echKey;
        private HpkeRecipient? _echRecipient;
        private byte _echConfigId;
        private HpkeSymmetricCipherSuite _echCipherSuite;
        private bool _sendEchRetryConfigs;

        /// <summary>
        /// <c>true</c> when the client's ClientHelloInner was decrypted, and the handshake runs on it
        /// (RFC 9849 §7.1).
        /// </summary>
        public bool EchAccepted { get; private set; }

        /// <summary>
        /// The name the client asks for (server_name, RFC 6066 §3) in the ClientHello the handshake
        /// runs on: with ECH accepted the one of the ClientHelloInner, which only this server saw.
        /// </summary>
        public string? ServerName { get; private set; }

        /// <summary>
        /// The certificate type this server authenticates with, as negotiated (RFC 7250):
        /// <see cref="TLSCertificateType.X509"/> unless its key is shown raw
        /// (<see cref="ServerCertificate.RawPublicKeys"/>) and the client takes raw public keys.
        /// </summary>
        public TLSCertificateType ServerCertificateType { get; private set; } = TLSCertificateType.X509;

        /// <summary>
        /// The certificate type the client is to authenticate with, as negotiated (RFC 7250):
        /// <see cref="TLSCertificateType.X509"/> unless the key pins its key is checked against take
        /// raw public keys and the client offers one.
        /// </summary>
        public TLSCertificateType ClientCertificateType { get; private set; } = TLSCertificateType.X509;

        /// <summary>
        /// The validated client certificate (mutual TLS), or <c>null</c> if none was asked for, none was
        /// presented, validation failed under <see cref="ClientCertificateMode.Request"/> - or the
        /// client authenticated with a raw public key, which has no certificate: see
        /// <see cref="ClientKey"/>.
        /// </summary>
        public X509Certificate2? ClientCertificate { get; private set; }

        /// <summary>
        /// The key the client proved to hold, validated: the key of <see cref="ClientCertificate"/>, or
        /// its raw public key. In a resumed handshake, in which a client shows no key, the key it
        /// showed when the ticket was issued, where that was checked against key pins. <c>null</c> if
        /// none was asked for, none was presented, or validation failed.
        /// </summary>
        public TLSPeerKey? ClientKey { get; private set; }

        /// <summary>
        /// The outcome of client authentication, for the application above.
        /// </summary>
        public ClientAuthenticationResult ClientAuthentication => _certificateRequestSent
            ? new ClientAuthenticationResult(true, ClientCertificate, _clientCertFailure) { Key = ClientKey }
            : ClientKey is not null
                  ? new ClientAuthenticationResult(false, null, null) { Key = ClientKey }
                  : ClientAuthenticationResult.NotRequested;

        /// <summary>
        /// The random of the ClientHello the handshake is running on — the connection identifier of the
        /// key log. After a HelloRetryRequest that is the random of ClientHello2.
        /// </summary>
        private ReadOnlySpan<byte> ClientRandom => ClientHelloParser.ClientRandom(_clientHello1);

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

        // RFC 9001 §4.6.3: QUIC and the application protocol have a say in 0-RTT, too - whether what a
        // client remembers with its ticket still fits this server - and note down what they need for it.
        private readonly Func<ResumptionLookup, bool>? _acceptEarlyData;
        private readonly Func<byte[]>? _applicationState;

        public TlsServerHandshake(
            ServerCertificate certificate,
            byte[] quicTransportParameters,
            IReadOnlyList<NamedGroup>? preferredGroups = null,
            IReadOnlyList<CipherSuite>? preferredCipherSuites = null,
            ServerResumptionCache? resumptionCache = null,
            uint ticketLifetimeSeconds = 7200,
            uint maxEarlyDataSize = 0,
            KeyLog? keyLog = null,
            ClientCertificateOptions? clientCertificate = null,
            EchServerOptions? ech = null,
            Func<ResumptionLookup, bool>? acceptEarlyData = null,
            Func<byte[]>? applicationState = null)
        {
            _acceptEarlyData = acceptEarlyData;
            _applicationState = applicationState;
            _keyLog = keyLog;
            _ech = ech is { Keys.Count: > 0 } ? ech : null;
            _certificate = certificate;
            _clientCertificate = clientCertificate is { Mode: not ClientCertificateMode.None } ? clientCertificate : null;
            _quicTransportParameters = quicTransportParameters;
            _preferredGroups = preferredGroups ?? [NamedGroup.X25519, NamedGroup.Secp256r1];
            // Preference: AES-128, then ChaCha20, then AES-256; the server accepts all three.
            _preferredCipherSuites = preferredCipherSuites ??
                [CipherSuite.Aes128GcmSha256, CipherSuite.ChaCha20Poly1305Sha256, CipherSuite.Aes256GcmSha384];
            _resumptionCache = resumptionCache;
            _ticketLifetimeSeconds = ticketLifetimeSeconds;
            _maxEarlyDataSize = maxEarlyDataSize;
        }

        /// <summary>
        /// <c>true</c> when a client PSK offer was accepted and the handshake ran via resumption.
        /// </summary>
        public bool ResumptionAccepted => _pskAccepted;

        public byte[]? EarlyTrafficSecret => _earlyTrafficSecret;
        public CipherSuite? EarlyDataCipherSuite => _earlyTrafficSecret is not null ? _cipherSuite : null;
        public bool EarlyDataAccepted { get; private set; }

        public CipherSuite? NegotiatedCipherSuite { get; private set; }

        /// <summary>
        /// The key-exchange group the server picked from the client's key shares. Set with the server
        /// flight, i.e. before <see cref="NegotiatedCipherSuite"/> — and after a HelloRetryRequest it is
        /// the group of the SECOND ClientHello, which is the one the secret actually comes from.
        /// </summary>
        public NamedGroup? NegotiatedGroup { get; private set; }

        public HandshakeTrafficSecrets? HandshakeSecrets { get; private set; }
        public ApplicationTrafficSecrets? ApplicationSecrets { get; private set; }
        public byte[]? PeerQuicTransportParameters { get; private set; }
        public bool ClientFinishedValid { get; private set; }
        public bool IsComplete => _state == State.Complete;

        /// <summary>
        /// TLS keying-material exporter (RFC 8446 §7.5) based on the <c>exporter_master_secret</c>;
        /// available once the application secrets are derived (with the server Finished).
        /// </summary>
        public byte[] ExportKeyingMaterial(string label, ReadOnlySpan<byte> context, int length)
            => _exporterMasterSecret is { } secret && _ks is { } ks
                ? ks.ExportKeyingMaterial(secret, label, context, length)
                : throw new InvalidOperationException("Keying-material export only possible after the server Finished (RFC 8446 §7.5).");

        /// <summary>
        /// Whether a HelloRetryRequest was sent (diagnostics/test).
        /// </summary>
        public bool SentHelloRetryRequest { get; private set; }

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
                case HandshakeType.ClientHello when _state == State.New:
                    ProcessClientHello(message, isSecond: false);
                    break;
                case HandshakeType.ClientHello when _state == State.WaitClientHello2:
                    ProcessClientHello(message, isSecond: true);
                    break;
                // Client authentication (RFC 8446 §4.4): Certificate and CertificateVerify arrive in the
                // client's flight, before its Finished — and both go into the transcript that Finished
                // is computed over.
                case HandshakeType.Certificate when _state == State.WaitClientFinished:
                    ProcessClientCertificate(message);
                    break;
                case HandshakeType.CertificateVerify when _state == State.WaitClientFinished:
                    ProcessClientCertificateVerify(message);
                    break;
                case HandshakeType.Finished when _state == State.WaitClientFinished:
                    RequireClientCertificateIfDemanded();
                    VerifyClientFinished(message);
                    _transcript!.Append(message.Full.Span); // through client Finished – the basis for res_master
                    _state = State.Complete;
                    if (ClientFinishedValid)
                        IssueNewSessionTicket();
                    break;
            }
        }

        /// <summary>
        /// The client's Certificate. An empty one is legal — it is how a client declines (§4.4.2.4) —
        /// so the decision what to do about it is deferred to <see cref="RequireClientCertificateIfDemanded"/>,
        /// after the flight is complete.
        /// </summary>
        private void ProcessClientCertificate(HandshakeMessage message)
        {
            if (!_certificateRequestSent)
                throw new TlsHandshakeException(TlsAlert.UnexpectedMessage, "Client sent a Certificate without being asked.");
            if (!CertificateMessage.TryParseWithContext(message.Body.Span, out List<byte[]> chain, out byte[] context))
                throw new TlsHandshakeException(TlsAlert.DecodeError, "Invalid client Certificate message.");
            // §4.4.2: the context is echoed from our CertificateRequest, which is always empty here.
            if (context.Length != 0)
                throw new TlsHandshakeException(TlsAlert.DecodeError, "Client echoed an unknown certificate_request_context.");

            // RFC 8446 §4.4.2: a raw public key is one entry at most. Whether the entries are what was
            // negotiated - certificates or a key - shows when they are read (ProcessClientCertificateVerify).
            if (ClientCertificateType == TLSCertificateType.RawPublicKey && chain.Count > 1)
                throw new TlsHandshakeException(TlsAlert.BadCertificate,
                                                $"Client sent {chain.Count} entries where a raw public key is a single one.");

            _clientCertChain = chain;
            // The hash BEFORE this message is not what CertificateVerify signs — that one covers the
            // Certificate too, so append first and take the hash when the CertificateVerify arrives.
            _transcript!.Append(message.Full.Span);
        }

        private void ProcessClientCertificateVerify(HandshakeMessage message)
        {
            if (_clientCertChain is null)
                throw new TlsHandshakeException(TlsAlert.UnexpectedMessage, "CertificateVerify without a preceding Certificate.");
            if (_clientCertChain.Count == 0)
                // §4.4.2.4: a client that sends an empty Certificate has nothing to prove possession of.
                throw new TlsHandshakeException(TlsAlert.UnexpectedMessage, "CertificateVerify after an empty Certificate.");
            if (!CertificateVerify.TryParse(message.Body.Span, out SignatureScheme scheme, out byte[] signature))
                throw new TlsHandshakeException(TlsAlert.DecodeError, "Invalid client CertificateVerify message.");

            // RFC 8446 §4.4.3: the signature algorithm "MUST be one of those present in the
            // supported_signature_algorithms field of the signature_algorithms extension in the
            // CertificateRequest message".
            if (!_clientCertificate!.SignatureSchemes.Contains(scheme))
                throw new TlsHandshakeException(TlsAlert.IllegalParameter,
                                                $"Client signed its CertificateVerify with {scheme}, which was not offered.");

            try
            {
                // Signed over the transcript up to and including the client's Certificate, with the
                // CLIENT context string — that is what keeps a server signature from being replayed here.
                if (ClientCertificateType == TLSCertificateType.RawPublicKey)
                {
                    // RFC 7250: the one entry is the client's SubjectPublicKeyInfo. A certificate sent
                    // in its place is no SubjectPublicKeyInfo, and refused as a malformed key.
                    ClientKey = PeerCertificateValidator.ValidateRawPublicKey(
                        _clientCertChain, scheme, signature, _transcript!.CurrentHash(),
                        CertificateVerify.ClientContext, _clientCertificate.Validation);
                }
                else
                {
                    ClientCertificate = PeerCertificateValidator.ValidateClient(
                        _clientCertChain, scheme, signature, _transcript!.CurrentHash(),
                        _clientCertificate.Validation);
                    ClientKey = TLSPeerKey.FromCertificate(ClientCertificate);
                }
            }
            catch (CertificateValidationException e)
            {
                // Under Request the application decides what an untrusted client is worth; under Require
                // the handshake ends here (see RequireClientCertificateIfDemanded).
                _clientCertFailure = e.Message;
                _clientCertFailureAlert = e.Alert ?? TlsAlert.BadCertificate;
            }

            _transcript!.Append(message.Full.Span);
        }

        /// <summary>
        /// Applies the policy once the client's authentication messages are in: under
        /// <see cref="ClientCertificateMode.Require"/> a missing or rejected certificate ends the
        /// handshake (§4.4.2.4 "abort the handshake with a certificate_required alert"), and under
        /// <see cref="ClientCertificateMode.Request"/> it does where <see cref="ClientCertificateOptions.Admit"/>
        /// does not let the client go on.
        /// </summary>
        private void RequireClientCertificateIfDemanded()
        {
            if (_clientCertificate is not { } clientAuth)
                return;
            // In a resumed handshake no certificate is asked for, and the key is the one the ticket
            // was issued to (TryAcceptResumption).
            if (ClientKey is not null)
                return;
            if (clientAuth.Mode == ClientCertificateMode.Request && clientAuth.Admit is { } admit)
            {
                bool admitted;
                try
                {
                    admitted = admit(ClientAuthentication);
                }
                catch (Exception)
                {
                    // As a validator of TLS over TCP that throws: the handshake fails.
                    admitted = false;
                }
                if (admitted)
                    return;
            }
            else if (clientAuth.Mode != ClientCertificateMode.Require)
                return;
            throw _clientCertFailure is null
                ? new TlsHandshakeException(TlsAlert.CertificateRequired,
                                            "Client presented no certificate although one is required.")
                : new TlsHandshakeException(_clientCertFailureAlert,
                                            $"Client certificate rejected: {_clientCertFailure}");
        }

        /// <summary>
        /// Issues a NewSessionTicket after the handshake (RFC 8446 §4.6.1), provided a ticket store is set:
        /// derives the resumption_master_secret, chooses nonce + PSK, stores them under a new identity in
        /// the store and enqueues the message at application level (post-handshake, 1-RTT).
        /// </summary>
        private void IssueNewSessionTicket()
        {
            if (_newTicketIssued || _resumptionCache is null || ApplicationSecrets is null || _ks is null)
                return;
            _newTicketIssued = true;

            byte[] resMaster = _ks.ResumptionMasterSecret(ApplicationSecrets.MasterSecret, _transcript!.CurrentHash());
            byte[] nonce = RandomNumberGenerator.GetBytes(8);
            byte[] psk = _ks.ResumptionPsk(resMaster, nonce);
            uint ageAdd = BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4));
            // ageAdd and lifetime are stored with the ticket — the server needs both later for the
            // §8.3 freshness check and for expiry.
            // The ticket remembers the key the client showed, where it was checked against key pins:
            // a resumption shows no key, and is taken while that key's pin is still among the pins.
            byte[] identity = _resumptionCache.Issue(psk, _cipherSuite, _maxEarlyDataSize, _quicTransportParameters,
                                                     ageAdd, _ticketLifetimeSeconds,
                                                     clientKey: _clientCertificate?.Validation.KeyPins is not null ? ClientKey : null,
                                                     applicationState: _applicationState?.Invoke());

            byte[] ticket = Messages.NewSessionTicket.Build(
                _ticketLifetimeSeconds, ageAdd, nonce, identity, _maxEarlyDataSize);
            _outgoing.Enqueue((EncryptionLevel.Application, ticket));
        }

        private void ProcessClientHello(HandshakeMessage message, bool isSecond)
        {
            if (!ClientHelloParser.TryParse(message.Full.Span, out ClientHelloInfo? ch) || ch is null)
                throw new InvalidOperationException("Invalid ClientHello.");

            // ECH (RFC 9849 §7.1): the ClientHello the handshake runs on - the ClientHelloInner where
            // it is decrypted, the ClientHello as it came otherwise.
            byte[] hello = isSecond
                ? SecondClientHello(message.Full.Span, ref ch)
                : FirstClientHello(message.Full.Span, ref ch);
            ServerName = ch.ServerName;

            // Negotiate the cipher suite: first preferred one the client offers (only at the first ClientHello).
            if (!isSecond)
            {
                if (!TrySelectCipherSuite(ch, out _cipherSuite))
                    throw new InvalidOperationException("No common cipher suite (handshake_failure).");
                NegotiatedCipherSuite = _cipherSuite;
            }

            PeerQuicTransportParameters = ch.QuicTransportParameters;

            if (isSecond)
            {
                // Second ClientHello after HRR: the transcript already holds synthetic+HRR; now append CH2.
                if (!ch.KeyShares.TryGetValue((ushort)_requestedGroup, out byte[]? clientKeyShare2))
                    throw new InvalidOperationException("ClientHello2 does not contain the requested group.");
                TryAcceptResumption(ch, hello, isSecond: true);
                _transcript!.Append(hello);
                NegotiateCertificateTypes(ch);
                EmitServerFlight(_requestedGroup, clientKeyShare2);
                return;
            }

            _clientHello1 = hello;

            // 1) Is there a preferred group for which the client already sends a key share?
            if (TrySelectGroupWithKeyShare(ch, out NamedGroup group, out byte[]? clientKeyShare))
            {
                _ks = new KeySchedule(_cipherSuite);
                _transcript = new Transcript(_ks.Hash);
                TryAcceptResumption(ch, hello, isSecond: false);
                _transcript.Append(hello);
                NegotiateCertificateTypes(ch);
                EmitServerFlight(group, clientKeyShare!);
                return;
            }

            // 2) Otherwise: a preferred group the client lists in supported_groups → HelloRetryRequest.
            if (TrySelectGroupForHrr(ch, out NamedGroup hrrGroup))
            {
                SendHelloRetryRequest(hrrGroup);
                return;
            }

            throw new InvalidOperationException("No common named group (handshake_failure).");
        }

        #region ECH (RFC 9849 §7)

        /// <summary>
        /// The first ClientHello (§7.1). Without an encrypted_client_hello it is the one the handshake
        /// runs on. One of the inner type is illegal_parameter: in shared mode an inner never comes
        /// from the network (§7). One of the outer type is decrypted with the keys whose config_id it
        /// names (§7.1, the method an implementation MUST use unless told otherwise) and whose
        /// configuration has its cipher suite; where one opens it, the ClientHelloInner is rebuilt
        /// and checked, and the handshake runs on it. Where none does - or this server has no keys -
        /// the handshake runs on the ClientHelloOuter, and with keys the client gets retry_configs.
        /// </summary>
        private byte[] FirstClientHello(ReadOnlySpan<byte> outer, ref ClientHelloInfo ch)
        {
            if (ch.EncryptedClientHello is not { } data)
                return outer.ToArray();

            EchClientHelloExtension ech = EchClientHelloExtension.Parse(data);
            if (ech.Type != EchClientHelloType.Outer)
                throw new TlsHandshakeException(TlsAlert.IllegalParameter, "A ClientHelloInner came from the network.");
            if (_ech is null)
                return outer.ToArray();

            _sendEchRetryConfigs = true;
            if (!ClientHelloLayout.TryReadMessage(outer, out ClientHelloLayout? layout))
                throw new TlsHandshakeException(TlsAlert.DecodeError, "The ClientHelloOuter does not parse.");
            (int offset, int length) = EchCodec.PayloadPosition(layout!, ech.Payload.Length);
            byte[] aad = EchCodec.OuterAad(outer, offset, length);

            foreach (EchServerKey key in _ech.Keys)
            {
                if (key.Config.ConfigId != ech.ConfigId ||
                    !key.Config.CipherSuites.Contains(ech.CipherSuite) ||
                    !HpkeSuites.TryCreate(key.Config.KemId, ech.CipherSuite, out HpkeSuite? suite))
                    continue;

                Hpke? hpke = null;
                HpkeRecipient? recipient = null;
                byte[] encoded;
                try
                {
                    hpke = Hpke.ImportDecapsulationKey(suite!, key.PrivateKey);
                    recipient = hpke.CreateRecipient(ech.Enc, EchCodec.HpkeInfo(key.Config));
                    encoded = recipient.Open(ech.Payload, aad);
                }
                catch (CryptographicException)
                {
                    // Not for this key: a GREASE extension, a key of the same config_id, or an outer
                    // that was changed on the way (§10.12.3). The next candidate, or the outer.
                    recipient?.Dispose();
                    hpke?.Dispose();
                    continue;
                }

                // Decrypted: from here on, what is wrong with the inner ends the handshake.
                byte[] inner = EchCodec.DecodeInner(encoded, outer, layout!);
                ch = CheckedInner(inner);

                _echKey = hpke;
                _echRecipient = recipient;
                _echConfigId = ech.ConfigId;
                _echCipherSuite = ech.CipherSuite;
                _sendEchRetryConfigs = false;
                EchAccepted = true;
                return inner;
            }

            return outer.ToArray();
        }

        /// <summary>
        /// The second ClientHello, after a HelloRetryRequest (§7.1.1). Where ECH was not accepted,
        /// it is the one the handshake runs on, and an encrypted_client_hello in it is not looked at.
        /// Where it was, the second ClientHelloOuter has to carry the extension (missing_extension
        /// otherwise) with the same cipher suite and config_id and no enc (illegal_parameter
        /// otherwise), and the same HPKE context has to open it (decrypt_error otherwise).
        /// </summary>
        private byte[] SecondClientHello(ReadOnlySpan<byte> outer, ref ClientHelloInfo ch)
        {
            if (!EchAccepted)
                return outer.ToArray();

            if (ch.EncryptedClientHello is not { } data)
                throw new TlsHandshakeException(TlsAlert.MissingExtension,
                                                "The second ClientHelloOuter has no encrypted_client_hello.");
            EchClientHelloExtension ech = EchClientHelloExtension.Parse(data);
            if (ech.Type != EchClientHelloType.Outer ||
                ech.ConfigId != _echConfigId ||
                ech.CipherSuite != _echCipherSuite ||
                ech.Enc.Length != 0)
                throw new TlsHandshakeException(TlsAlert.IllegalParameter,
                                                "The encrypted_client_hello of the second ClientHelloOuter does not go on from the first.");

            if (!ClientHelloLayout.TryReadMessage(outer, out ClientHelloLayout? layout))
                throw new TlsHandshakeException(TlsAlert.DecodeError, "The ClientHelloOuter does not parse.");
            (int offset, int length) = EchCodec.PayloadPosition(layout!, ech.Payload.Length);

            byte[] encoded;
            try
            {
                encoded = _echRecipient!.Open(ech.Payload, EchCodec.OuterAad(outer, offset, length));
            }
            catch (CryptographicException)
            {
                throw new TlsHandshakeException(TlsAlert.DecryptError,
                                                "The second ClientHelloInner does not decrypt.");
            }

            byte[] inner = EchCodec.DecodeInner(encoded, outer, layout!);
            ch = CheckedInner(inner);
            return inner;
        }

        /// <summary>
        /// A rebuilt ClientHelloInner, parsed and checked (§7.1): it has to carry the inner
        /// encrypted_client_hello and offer nothing below TLS 1.3 - illegal_parameter otherwise.
        /// </summary>
        private static ClientHelloInfo CheckedInner(byte[] inner)
        {
            if (!ClientHelloParser.TryParse(inner, out ClientHelloInfo? ch) || ch is null)
                throw new TlsHandshakeException(TlsAlert.DecodeError, "The ClientHelloInner does not parse.");

            if (ch.EncryptedClientHello is not { } data ||
                EchClientHelloExtension.Parse(data).Type != EchClientHelloType.Inner)
                throw new TlsHandshakeException(TlsAlert.IllegalParameter,
                                                "The ClientHelloInner has no inner encrypted_client_hello.");

            if (ch.SupportedVersions is not { Count: > 0 } versions || versions.Any(version => version < TlsVersions.Tls13))
                throw new TlsHandshakeException(TlsAlert.IllegalParameter,
                                                "The ClientHelloInner offers a version below TLS 1.3.");
            return ch;
        }

        /// <summary>
        /// Writes the confirmation that ECH was accepted into the last eight bytes of a ServerHello's
        /// random (§7.2): over the transcript up to it, with those bytes zeroed.
        /// </summary>
        private void ConfirmEch(byte[] serverHello)
        {
            serverHello.AsSpan(EchCodec.AcceptConfirmationOffset, EchCodec.ConfirmationLength).Clear();
            byte[] confirmation = EchCodec.Confirmation(_ks!, ClientHelloParser.ClientRandom(_clientHello1),
                                                        EchCodec.AcceptConfirmationLabel, _transcript!.HashWith(serverHello));
            confirmation.CopyTo(serverHello, EchCodec.AcceptConfirmationOffset);
        }

        #endregion

        /// <summary>
        /// Chooses the certificate types (RFC 7250 §4.2) from what the ClientHello offers. A handshake
        /// that is resumed shows no certificates, and chooses none.
        /// <para>
        /// <b>The server's own key</b>, by <see cref="ServerCertificate.RawPublicKeys"/>: raw where the
        /// key may be shown raw and the client takes a raw public key, in its certificate where the
        /// client takes one - a client that sends no <c>server_certificate_type</c> does. Where
        /// neither fits - the key is shown raw alone and the client does not take it, or the client
        /// takes a raw public key alone and the key is not shown raw - the handshake ends with
        /// unsupported_certificate.
        /// </para>
        /// <para>
        /// <b>The client's key</b>, where one is asked for, by the
        /// <see cref="KeyPinPolicy.RawPublicKeys"/> of the key pins it is checked against: raw where
        /// they take raw public keys and the client offers one, else X.509. Where they take raw
        /// public keys alone and the client offers none, a client that has to authenticate
        /// (<see cref="ClientCertificateMode.Require"/>) ends here with unsupported_certificate; one
        /// that only may is asked all the same, and its certificate is refused by the key pins.
        /// </para>
        /// </summary>
        private void NegotiateCertificateTypes(ClientHelloInfo ch)
        {
            if (_pskAccepted)
                return;

            const byte rawPublicKey = (byte)TLSCertificateType.RawPublicKey;
            const byte x509 = (byte)TLSCertificateType.X509;

            // --- server_certificate_type -----------------------------------------------------------
            RawPublicKeyMode own = _certificate.RawPublicKeys;
            IReadOnlyList<byte>? taken = ch.ServerCertificateTypes; // null: X.509 alone

            if (own != RawPublicKeyMode.Off && taken is not null && taken.Contains(rawPublicKey))
            {
                ServerCertificateType = TLSCertificateType.RawPublicKey;
                _sendServerCertificateType = true;
            }
            else if (own == RawPublicKeyMode.Require)
                throw new TlsHandshakeException(TlsAlert.UnsupportedCertificate,
                                                "This server shows its key as a raw public key alone, and the client does not take one.");
            else if (taken is not null && !taken.Contains(x509))
                throw new TlsHandshakeException(TlsAlert.UnsupportedCertificate,
                                                "The client takes none of the certificate types this server can show.");
            else
                // X.509. Said in EncryptedExtensions where the key could have been shown raw; a
                // server that never shows it raw answers as it always did, without the extension.
                _sendServerCertificateType = taken is not null && own != RawPublicKeyMode.Off;

            // --- client_certificate_type -----------------------------------------------------------
            if (_clientCertificate is not { } clientAuth)
                return;

            RawPublicKeyMode theirs = clientAuth.Validation.KeyPins?.RawPublicKeys ?? RawPublicKeyMode.Off;
            IReadOnlyList<byte>? offered = ch.ClientCertificateTypes; // null: X.509 alone

            if (theirs != RawPublicKeyMode.Off && offered is not null && offered.Contains(rawPublicKey))
            {
                ClientCertificateType = TLSCertificateType.RawPublicKey;
                _sendClientCertificateType = true;
            }
            else if (theirs == RawPublicKeyMode.Require || (offered is not null && !offered.Contains(x509)))
            {
                // No type in common. A client that has to authenticate cannot.
                if (clientAuth.Mode == ClientCertificateMode.Require)
                    throw new TlsHandshakeException(
                        TlsAlert.UnsupportedCertificate,
                        theirs == RawPublicKeyMode.Require
                            ? "This server takes a client's key as a raw public key alone, and the client offers none."
                            : "The client offers none of the certificate types this server takes from a client.");
            }
            else
                _sendClientCertificateType = offered is not null && theirs != RawPublicKeyMode.Off;
        }

        private void SendHelloRetryRequest(NamedGroup group)
        {
            _requestedGroup = group;
            _ks = new KeySchedule(_cipherSuite);
            _transcript = new Transcript(_ks.Hash);

            // RFC 8446 §4.4.1: ClientHello1 → synthetic message_hash message.
            _transcript.Append(SyntheticMessageHash(_ks.TranscriptHash(_clientHello1), _ks.HashLength));

            // ECH accepted (RFC 9849 §7.2.1): the HelloRetryRequest confirms it in an
            // encrypted_client_hello, computed with the eight bytes zeroed - its last eight bytes.
            byte[] hrr;
            if (EchAccepted)
            {
                hrr = ServerHello.BuildHelloRetryRequest(_cipherSuite, group, new byte[EchCodec.ConfirmationLength]);
                byte[] confirmation = EchCodec.Confirmation(_ks, ClientHelloParser.ClientRandom(_clientHello1),
                                                            EchCodec.HelloRetryRequestConfirmationLabel, _transcript.HashWith(hrr));
                confirmation.CopyTo(hrr, hrr.Length - EchCodec.ConfirmationLength);
            }
            else
                hrr = ServerHello.BuildHelloRetryRequest(_cipherSuite, group);
            _transcript.Append(hrr);
            _outgoing.Enqueue((EncryptionLevel.Initial, hrr));
            SentHelloRetryRequest = true;
            _state = State.WaitClientHello2;
        }

        /// <summary>
        /// Checks a client PSK offer (RFC 8446 §4.2.11): resolves the ticket identity in the store and
        /// verifies the binder over the truncated ClientHello. On success, resumption is accepted.
        /// Precondition: _ks and _transcript are created, and the ClientHello has not been appended yet.
        /// <para>
        /// After a HelloRetryRequest the ticket of the second ClientHello counts, and its binder covers
        /// what came before as well (§4.2.11.2). Until 2026-12-29 it was not looked at, and the
        /// handshake was a full one.
        /// </para>
        /// </summary>
        private void TryAcceptResumption(ClientHelloInfo ch, byte[] hello, bool isSecond)
        {
            if (_resumptionCache is null || !ch.OffersPskDheKe || ch.OfferedPsks.Count == 0 || ch.PskBinderListOffset < 0)
                return;

            OfferedPsk offer = ch.OfferedPsks[0];
            // Look up WITHOUT consuming: the binder is unverified at this point, so consuming here would
            // let anyone who merely saw a ticket identity destroy the legitimate client's ticket.
            if (!_resumptionCache.TryResolve(offer.Identity, offer.ObfuscatedAge, out ResumptionLookup? found) ||
                found is null)
                return;

            // A resumption shows no key. Where a client's key is checked against key pins, a ticket
            // is taken only from a client whose key was checked against them when the ticket was
            // issued, and only while that key's pin is still among them - else a resumption would go
            // on admitting a key whose pin was removed. Without it: a full handshake, in which the
            // key is asked for again.
            if (_clientCertificate?.Validation.KeyPins is { } clientPins &&
                (found.ClientKey is not { } ticketKey || !clientPins.Contains(ticketKey.KeyPin)))
                return;

            // Binder = HMAC(finished_key(binder_key), transcript hash(ClientHello up to just before the binder list)).
            // A hash mismatch (wrong suite) automatically fails here on the length difference.
            byte[] psk = found.Psk;
            byte[] binderKey = _ks!.ResumptionBinderKey(psk);
            byte[] truncatedHash = _transcript!.HashWith(hello.AsSpan(0, ch.PskBinderListOffset));
            byte[] expected = _ks.FinishedVerifyData(binderKey, truncatedHash);
            if (!CryptographicOperations.FixedTimeEquals(expected, offer.Binder))
                return;

            // Single-use ticket (RFC 8446 §8.1, MUST via RFC 9001 §9.2): only the FIRST user gets the
            // ticket. A replay — and a concurrent ClientHello carrying the same ticket — loses the race
            // here and falls back to a full handshake.
            if (!_resumptionCache.TryConsume(offer.Identity))
                return;

            _pskAccepted = true;
            _selectedPsk = psk;
            if (_clientCertificate?.Validation.KeyPins is not null)
                ClientKey = found.ClientKey; // the key this client showed when the ticket was issued

            // Accept 0-RTT when the client offers early_data, we permit it (max_early_data_size > 0) AND
            // the ticket age claimed by the client is plausible (freshness check, RFC 8446 §8.3), and
            // the cipher suite is the ticket's, whose keys protect it (§4.2.10). After a
            // HelloRetryRequest there is none. QUIC and the application have the last word.
            // The QUIC layer derives the early secret (client_early_traffic_secret) to READ the 0-RTT packets.
            if (!isSecond && ch.OffersEarlyData && _maxEarlyDataSize > 0 && found.EarlyDataFresh &&
                found.CipherSuite == _cipherSuite && _acceptEarlyData?.Invoke(found) != false)
            {
                EarlyDataAccepted = true;
                _earlyTrafficSecret = _ks.ClientEarlyTrafficSecret(psk, _ks.TranscriptHash(_clientHello1));
                _keyLog?.Write(KeyLog.ClientEarlyTrafficSecret, ClientRandom, _earlyTrafficSecret);
            }
        }

        /// <summary>
        /// Produces the server flight (ServerHello + handshake messages). The transcript extends up to before the ServerHello.
        /// </summary>
        private void EmitServerFlight(NamedGroup group, byte[] clientKeyShare)
        {
            NegotiatedGroup = group;
            using IKeyExchange kex = KeyExchange.Create(group);
            // Server side: produce response + secret from the client share. With (EC)DHE the response is our
            // own public key; with the KEM hybrid (X25519MLKEM768) the ciphertext — so it depends on the
            // client share and must be computed BEFORE the ServerHello.
            (byte[] responseShare, byte[] shared) = kex.Encapsulate(clientKeyShare);

            // With accepted resumption: selected_identity in the ServerHello, PSK into the early secret, NO certificate.
            ushort? selectedIdentity = _pskAccepted ? (ushort)0 : null;
            byte[] serverHello = ServerHello.Build(_cipherSuite, group, responseShare, selectedIdentity);
            if (EchAccepted)
                ConfirmEch(serverHello);
            _outgoing.Enqueue((EncryptionLevel.Initial, serverHello));
            _transcript!.Append(serverHello);

            ReadOnlySpan<byte> psk = _pskAccepted ? _selectedPsk : default;
            HandshakeSecrets = _ks!.DeriveHandshakeSecrets(shared, _transcript.CurrentHash(), psk);
            LogHandshakeSecrets();

            byte[] encryptedExtensions = BuildEncryptedExtensions();
            _transcript.Append(encryptedExtensions);
            _outgoing.Enqueue((EncryptionLevel.Handshake, encryptedExtensions));

            if (!_pskAccepted)
            {
                // Client authentication, if configured. §4.3.2: "This message, if sent, MUST follow
                // EncryptedExtensions" — and servers authenticating with a PSK MUST NOT send it in the
                // main handshake at all, which is why it lives inside this branch.
                if (_clientCertificate is { } clientAuth)
                {
                    byte[] certificateRequest = CertificateRequestMessage.Build(clientAuth.SignatureSchemes);
                    _transcript.Append(certificateRequest);
                    _outgoing.Enqueue((EncryptionLevel.Handshake, certificateRequest));
                    _certificateRequestSent = true;
                }

                // Full authentication only without resumption – with a PSK the binder vouches for the identity.
                // As negotiated: the bare SubjectPublicKeyInfo (RFC 7250), or the certificate and what
                // leads from it towards a root. CertificateVerify signs with the same key either way.
                byte[] certificate = ServerCertificateType == TLSCertificateType.RawPublicKey
                    ? CertificateMessage.BuildRawPublicKey(_certificate.SubjectPublicKeyInfo)
                    : CertificateMessage.Build(_certificate.Der, _certificate.IntermediatesDer);
                _transcript.Append(certificate);
                _outgoing.Enqueue((EncryptionLevel.Handshake, certificate));

                byte[] certificateVerify = BuildCertificateVerify(_transcript.CurrentHash());
                _transcript.Append(certificateVerify);
                _outgoing.Enqueue((EncryptionLevel.Handshake, certificateVerify));
            }

            byte[] verifyData = _ks.FinishedVerifyData(HandshakeSecrets.ServerHandshakeTrafficSecret, _transcript.CurrentHash());
            byte[] finished = Finished.BuildMessage(verifyData);
            _transcript.Append(finished);
            _outgoing.Enqueue((EncryptionLevel.Handshake, finished));

            _transcriptThroughServerFinished = _transcript.CurrentHash();
            ApplicationSecrets = _ks.DeriveApplicationSecrets(HandshakeSecrets.HandshakeSecret, _transcriptThroughServerFinished);
            // exporter_master_secret (RFC 8446 §7.1) over CH…server Finished — for §7.5 keying-material exports.
            _exporterMasterSecret = _ks.ExporterMasterSecret(ApplicationSecrets.MasterSecret, _transcriptThroughServerFinished);
            LogApplicationSecrets();
            _state = State.WaitClientFinished;
        }

        /// <summary>
        /// Chooses the first preferred cipher suite the client offers.
        /// </summary>
        private bool TrySelectCipherSuite(ClientHelloInfo ch, out CipherSuite suite)
        {
            foreach (CipherSuite preferred in _preferredCipherSuites)
                if (ch.CipherSuites.Contains((ushort)preferred))
                {
                    suite = preferred;
                    return true;
                }
            suite = CipherSuite.Aes128GcmSha256;
            return false;
        }

        private bool TrySelectGroupWithKeyShare(ClientHelloInfo ch, out NamedGroup group, out byte[]? keyShare)
        {
            foreach (NamedGroup g in _preferredGroups)
            {
                if (KeyExchange.IsSupported(g) && ch.KeyShares.TryGetValue((ushort)g, out keyShare))
                {
                    group = g;
                    return true;
                }
            }
            group = default;
            keyShare = null;
            return false;
        }

        private bool TrySelectGroupForHrr(ClientHelloInfo ch, out NamedGroup group)
        {
            foreach (NamedGroup g in _preferredGroups)
            {
                if (KeyExchange.IsSupported(g) && ch.SupportedGroups.Contains((ushort)g))
                {
                    group = g;
                    return true;
                }
            }
            group = default;
            return false;
        }

        private void VerifyClientFinished(HandshakeMessage finished)
        {
            // RFC 8446 §4.4: the client's Finished is a MAC over Transcript-Hash(Handshake Context,
            // Certificate, CertificateVerify) — so the current transcript, NOT the snapshot taken at our
            // own Finished. Without client authentication nothing was appended since, and the two are
            // the same value; with it, only this one is right.
            byte[] expected = _ks!.FinishedVerifyData(HandshakeSecrets!.ClientHandshakeTrafficSecret, _transcript!.CurrentHash());
            ClientFinishedValid = CryptographicOperations.FixedTimeEquals(expected, finished.Body.Span);
        }

        private static byte[] SyntheticMessageHash(byte[] hash, int hashLength)
        {
            byte[] message = new byte[4 + hashLength];
            message[0] = 0xFE; // message_hash
            message[3] = (byte)hashLength;
            hash.CopyTo(message, 4);
            return message;
        }

        // ---- Message builders --------------------------------------------------------------------

        private byte[] BuildEncryptedExtensions()
        {
            var w = new BufferWriter(64);
            try
            {
                w.WriteByte((byte)HandshakeType.EncryptedExtensions);
                int bodyLen = TlsWriter.BeginVector(ref w, 3);
                int extLen = TlsWriter.BeginVector(ref w, 2);

                w.WriteUInt16((ushort)ExtensionType.Alpn);
                int alpnExt = TlsWriter.BeginVector(ref w, 2);
                int protoList = TlsWriter.BeginVector(ref w, 2);
                w.WriteByte(2);
                w.WriteBytes("h3"u8);
                TlsWriter.EndVector(ref w, protoList, 2);
                TlsWriter.EndVector(ref w, alpnExt, 2);

                TlsWriter.WriteExtension(ref w, ExtensionType.QuicTransportParameters, _quicTransportParameters);

                // With accepted 0-RTT, confirm the (empty) early_data extension (RFC 8446 §4.2.10).
                if (EarlyDataAccepted)
                    TlsWriter.WriteExtension(ref w, ExtensionType.EarlyData, ReadOnlySpan<byte>.Empty);

                // The certificate types chosen (RFC 7250 §4.2): a single CertificateType each.
                if (_sendClientCertificateType)
                    TlsWriter.WriteExtension(ref w, ExtensionType.ClientCertificateType, [(byte)ClientCertificateType]);
                if (_sendServerCertificateType)
                    TlsWriter.WriteExtension(ref w, ExtensionType.ServerCertificateType, [(byte)ServerCertificateType]);

                // ECH offered and not accepted (RFC 9849 §7.1): the configurations to retry with.
                if (_sendEchRetryConfigs)
                    TlsWriter.WriteExtension(ref w, ExtensionType.EncryptedClientHello, _ech!.EncodeConfigList());

                TlsWriter.EndVector(ref w, extLen, 2);
                TlsWriter.EndVector(ref w, bodyLen, 3);
                return w.WrittenSpan.ToArray();
            }
            finally { w.Dispose(); }
        }

        private byte[] BuildCertificateVerify(byte[] transcriptHash)
        {
            byte[] content = CertificateVerify.BuildSignatureContent(CertificateVerify.ServerContext, transcriptHash);
            byte[] signature = _certificate.SignCertificateVerify(content);

            var w = new BufferWriter(signature.Length + 16);
            try
            {
                w.WriteByte((byte)HandshakeType.CertificateVerify);
                int bodyLen = TlsWriter.BeginVector(ref w, 3);
                w.WriteUInt16((ushort)_certificate.SignatureScheme);
                w.WriteUInt16((ushort)signature.Length);
                w.WriteBytes(signature);
                TlsWriter.EndVector(ref w, bodyLen, 3);
                return w.WrittenSpan.ToArray();
            }
            finally { w.Dispose(); }
        }

        public void Dispose()
        {
            _transcript?.Dispose();
            _echRecipient?.Dispose();
            _echKey?.Dispose();
        }
    }

}
