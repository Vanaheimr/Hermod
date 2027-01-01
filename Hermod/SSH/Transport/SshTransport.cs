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

using System.IO.Pipelines;
using System.Security.Cryptography;

// Our own "ExchangeHash" property below would otherwise shadow the ExchangeHash helper type.
using ExchangeHashCalc = org.GraphDefined.Vanaheimr.Hermod.SSH.ExchangeHash;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH
{

    /// <summary>
    /// A stateful SSH transport over an <see cref="IDuplexPipe"/>: it performs the initial key exchange,
    /// then owns the mutable per-direction cipher/MAC and packet-sequence-number state so that packets
    /// can be sent and received with correct framing — and so that a later key <b>re-exchange</b>
    /// (rekeying, RFC 4253 §9) can install fresh keys while preserving the original session id.
    /// </summary>
    /// <remarks>
    /// With strict-KEX (Terrapin mitigation) both sequence numbers reset to zero after <i>every</i>
    /// SSH_MSG_NEWKEYS, initial or subsequent — matching OpenSSH. Nothing of ours interleaves with a key
    /// exchange: what is sent during one is queued and written after our NEWKEYS, and what the peer sent
    /// before it saw our KEXINIT is held back until the exchange is over. With <see cref="RekeyLimits"/>
    /// set, a send or a receive that finds the keys used up starts a rekey by itself, which the receive
    /// loop completes. Instances are single reader; sends serialize themselves.
    /// </remarks>
    public sealed class SshTransport : IDisposable
    {

        #region Data

        private readonly IDuplexPipe             pipe;
        private readonly Boolean                 isServer;
        private readonly Byte[]                  vC;
        private readonly Byte[]                  vS;
        private readonly IReadOnlyList<ISshHostKey>?  hostKeys;   // server side: every key we may present
        private          ISshHostKey?                 hostKey;    // server side: the one the first exchange chose
        private readonly Func<Byte[], Boolean>?  verifyHostKey;   // client side
        private readonly String[]?               ciphers;
        private readonly String[]?               macs;
        private readonly String[]?               keyExchanges;
        private readonly String[]?               hostKeyAlgorithms;
        private readonly String[]                serverSignatureAlgorithms;
        private readonly Boolean                 requireStrictKex;

        private readonly Dictionary<String, String>  peerExtensions = [];

        private SshTransportCipher   sendCipher;
        private ISshMac?             sendMac;
        private UInt32               sendSequenceNumber;

        private SshTransportCipher   receiveCipher;
        private ISshMac?             receiveMac;
        private UInt32               receiveSequenceNumber;

        private Byte[]               sessionId      = [];
        private Byte[]               exchangeHash   = [];
        private Byte[]               serverHostKey  = [];
        private NegotiatedAlgorithms algorithms     = null!;
        private SshExporter?         exporter;

        // Whether a key exchange is currently running, and whether strict KEX (Terrapin mitigation,
        // CVE-2023-48795) is in force. Kept in a field of its own rather than read from `algorithms`:
        // during the initial key exchange `algorithms` is still null until NEWKEYS finishes, whereas
        // strict KEX must already forbid SSH_MSG_IGNORE / DEBUG / UNIMPLEMENTED inside that very exchange.
        private Boolean              keyExchangeInProgress;
        private Boolean              strictKex;

        // The class remark above calls this transport single-writer. This field is what makes that
        // true, rather than a request to whoever calls it: every send passes through it, and a key
        // exchange holds it for the whole exchange, so no other packet can interleave with KEX traffic.
        //
        // Two reasons, one older than the other. Framing: SendPacketAsync mutates sendSequenceNumber
        // and the send cipher's state, so two concurrent senders can emit packets whose sequence
        // numbers and MACs do not match what the peer computes — the very failure strict KEX exists to
        // make detectable, arriving by accident instead of by attack. Interop: OpenSSH 10.4 lists under
        // "Potentially incompatible changes" that it now disconnects "if the peer sends non-KEX
        // messages during a post-authentication key re-exchange", so a data packet slipping into a
        // rekey stopped being merely untidy and became a dropped connection.
        //
        // Holding a SEND lock across the exchange's receives is deliberate and cannot deadlock: a peer
        // drives a key exchange to completion without waiting on our channel data — that quiescence is
        // exactly what OpenSSH now enforces.
        private readonly SemaphoreSlim sendLock = new (1, 1);

        // Set under sendLock by CloseOutputAsync: nothing is written into the pipe after it is
        // completed - completing gives its buffers back to the pool every connection rents from. Set
        // by Dispose too: nothing is sealed under the keys it wipes.
        private volatile Boolean outputClosed;
        private Int32   closingOutput;

        // What has moved under the current keys, and since when - what an automatic rekey is measured
        // against. Sending is counted under sendLock, receiving by the one reader; both are read from
        // whichever task is sending, hence Interlocked.
        private Int64   bytesSentSinceKex;
        private Int64   bytesReceivedSinceKex;
        private Int64   packetsSentSinceKex;
        private Int64   packetsReceivedSinceKex;
        private Int64   lastKeyExchange;

        // An automatic rekey starts on whichever task sends, but only the reader can finish it. The
        // sender writes our KEXINIT; the reader takes the exchange over when the peer's KEXINIT arrives.
        // kexGate decides the one race between them: the peer's KEXINIT being read while ours is being
        // written.
        //
        //   pendingLocalKexInit    our KEXINIT is on the wire, and the exchange is to use it
        //   peerKexInitSeen        the reader has the peer's KEXINIT; nobody starts another exchange
        //   sendsHeld              from our KEXINIT to our NEWKEYS, what is sent waits in `held`
        //
        // Nothing but the exchange's own packets may go out between our KEXINIT and our NEWKEYS - and
        // OpenSSH 10.4 drops a peer that sends anything else. That used to be kept by holding sendLock
        // for the whole exchange, which could hang the connection: the exchange needs the reader, and
        // the reader sends too - a channel confirmation, a reply to a keepalive - from the very packet
        // it is handling. Waiting for sendLock there, it could never read the KEXINIT that would have
        // freed it. So sendLock is held for one packet at a time, as for any send, and what is sent
        // while sendsHeld is set is queued in order and written after our NEWKEYS, as OpenSSH does -
        // except channel data, which waits for the exchange to end instead. Data is what the
        // application pumps, never the reader, so waiting is safe there; and queued, a bulk sender
        // would pour megabytes into `held` during every exchange, for the reader to write out after it.
        //
        // Whatever the peer sends between our KEXINIT and its own is held back in `deferred` and handed
        // out after the exchange. From its KEXINIT to its NEWKEYS - peerKexInitSeen - the peer itself may
        // send nothing but the exchange, and ReceivePacketAsync refuses anything else.
        private readonly Object       kexGate = new ();
        private Byte[]?               pendingLocalKexInit;
        private Boolean               peerKexInitSeen;
        private Boolean               sendsHeld;
        private readonly Queue<Byte[]>  held = new ();
        private Int64                 heldBytes;
        private readonly CancellationTokenSource rekeyTimeoutCts = new ();
        private TaskCompletionSource  sendsReleased = CompletedSignal();
        private readonly Queue<(Byte[] Payload, UInt32 SequenceNumber)>  deferred  = new ();
        private Int64                 deferredBytes;

        // A peer that never answers our KEXINIT while it keeps sending is cut off here, instead of being
        // buffered without end. Same cap on our outbound rekey queue while waiting for the peer.
        private const Int64           MaxDeferredBytes    = 32 * 1024 * 1024;
        private const Int64           MaxHeldBytes        = 32 * 1024 * 1024;

        // Hard nonce-safety ceiling below 2^32 packets per key (ChaCha20-Poly1305 uses the 32-bit
        // sequence number as nonce). If a peer ignores our rekey at 2^31 packets, we abort before wrap.
        private const Int64           HardMaxPacketsPerKey = (1L << 32) - 1024;

        private static TaskCompletionSource CompletedSignal()
        {
            var signal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            signal.SetResult();
            return signal;
        }

        #endregion

        #region Properties

        /// <summary>
        /// The session identifier (the exchange hash of the <i>first</i> key exchange); stable across rekeys.
        /// </summary>
        public Byte[]                SessionId         => sessionId;

        /// <summary>
        /// The exchange hash H of the most recent key exchange.
        /// </summary>
        public Byte[]                ExchangeHash      => exchangeHash;

        /// <summary>
        /// The keying material exporter of the connection, fixed by the first key exchange and kept
        /// across rekeys; null before the first one.
        /// </summary>
        public SshExporter?          Exporter          => exporter;

        /// <summary>
        /// The algorithms negotiated in the most recent key exchange.
        /// </summary>
        public NegotiatedAlgorithms  Algorithms        => algorithms;

        /// <summary>
        /// The peer's host-key blob (K_S) from the most recent key exchange.
        /// </summary>
        public Byte[]                ServerHostKey     => serverHostKey;

        /// <summary>
        /// Whether this end is the server.
        /// </summary>
        public Boolean               IsServer          => isServer;

        /// <summary>
        /// How many key exchanges have completed (1 after the handshake, +1 per rekey).
        /// </summary>
        public Int32                 KeyExchangeCount  { get; private set; }

        /// <summary>
        /// The sequence number of the packet <see cref="ReceivePacketAsync"/> returned last - what an
        /// SSH_MSG_UNIMPLEMENTED answers with.
        /// </summary>
        internal UInt32              LastReceivedSequenceNumber  { get; private set; }

        /// <summary>
        /// Called with the sequence number of a packet of ours the peer does not know the message of
        /// (SSH_MSG_UNIMPLEMENTED).
        /// </summary>
        public Action<UInt32>?       PeerDidNotKnow              { get; set; }

        /// <summary>
        /// Whether the server has accepted this client's SSH_MSG_SERVICE_REQUEST for "ssh-userauth".
        /// The service is asked for once per connection: a server takes the request once, and a
        /// second one in the middle of authentication is a message it does not expect.
        /// </summary>
        internal Boolean             UserAuthServiceAccepted  { get; set; }

        /// <summary>
        /// What the peer said it is in its identification string - "SSH-2.0-PuTTY_Release_0.83", say -
        /// once the version exchange is done.
        /// </summary>
        public SshIdentificationString?  PeerIdentification  { get; private set; }

        /// <summary>
        /// The largest <c>packet_length</c> this end accepts from its peer — the server's
        /// <see cref="SshServerLimits.MaxPacketSize"/>. Set when the transport is created, so it already
        /// bounds the key exchange and authentication, where an unauthenticated peer is talking.
        /// </summary>
        public Int32                     MaxInboundPacketLength  { get; private set; } = SshPacketFraming.MaxPacketLength;

        /// <summary>
        /// The extensions received from the peer via SSH_MSG_EXT_INFO (RFC 8308), if any.
        /// </summary>
        public IReadOnlyDictionary<String, String>  PeerExtensions  => peerExtensions;

        /// <summary>
        /// When this transport renews its keys by itself, or null (the default) when it only rekeys on
        /// request or when the peer asks. Set by the connection layer once authentication is done:
        /// <see cref="SshChannelMultiplexer.Start"/> arms it, since only a running receive loop can
        /// complete an exchange this end starts while traffic flows.
        /// </summary>
        public SshRekeyLimits?       RekeyLimits       { get; set; }

        /// <summary>
        /// Maximum time allowed for a key re-exchange to complete once initiated (default 2 minutes).
        /// Prevents channel-data senders from blocking indefinitely if the peer stalls mid-rekey.
        /// Set to <see cref="TimeSpan.Zero"/> to disable.
        /// </summary>
        public TimeSpan              RekeyTimeout      { get; set; } = TimeSpan.FromMinutes(2);

        /// <summary>
        /// How long the current keys have been in use.
        /// </summary>
        public TimeSpan              TimeSinceKeyExchange
            => TimeProvider.System.GetElapsedTime(Interlocked.Read(ref lastKeyExchange));

        /// <summary>
        /// Whether the current keys have reached <see cref="RekeyLimits"/>, or the packet count after
        /// which every key is renewed (<see cref="SshRekeyLimits.MaxPacketsPerKey"/>, RFC 4344).
        /// The packet-count safety limit applies even when <see cref="RekeyLimits"/> is null.
        /// </summary>
        public Boolean               IsRekeyDue
            => KeyExchangeCount > 0 &&
               (Interlocked.Read(ref packetsSentSinceKex)     >= SshRekeyLimits.MaxPacketsPerKey ||
                Interlocked.Read(ref packetsReceivedSinceKex) >= SshRekeyLimits.MaxPacketsPerKey ||
                (RekeyLimits is { } limits &&
                 (Interlocked.Read(ref bytesSentSinceKex)     >= limits.DataVolume ||
                  Interlocked.Read(ref bytesReceivedSinceKex) >= limits.DataVolume ||
                  (limits.Interval is { } interval && TimeSinceKeyExchange >= interval))));

        /// <summary>
        /// Called on the receiving task after every completed key <i>re</i>-exchange, with the new
        /// <see cref="KeyExchangeCount"/> - the hook for an audit record. Exceptions are swallowed.
        /// </summary>
        public Action<Int32>?        Rekeyed           { get; set; }

        /// <summary>
        /// The peer's "server-sig-algs" list (the signature algorithms a server accepts for public-key
        /// auth), parsed from a received EXT_INFO, or null if the peer never advertised it.
        /// </summary>
        public String[]?             PeerServerSignatureAlgorithms
            => peerExtensions.TryGetValue(SshExtensionNames.ServerSigAlgs, out var value)
                   ? value.Split(',', StringSplitOptions.RemoveEmptyEntries)
                   : null;

        #endregion

        #region Constructor(s)

        private SshTransport(IDuplexPipe             Pipe,
                             Boolean                 IsServer,
                             Byte[]                  V_C,
                             Byte[]                  V_S,
                             IReadOnlyList<ISshHostKey>?  HostKeys,
                             Func<Byte[], Boolean>?  VerifyHostKey,
                             String[]?               Ciphers,
                             String[]?               Macs,
                             String[]?               KeyExchanges,
                             String[]?               HostKeyAlgorithms,
                             String[]?               ServerSignatureAlgorithms,
                             Boolean                 RequireStrictKex)
        {

            this.requireStrictKex           = RequireStrictKex;
            this.pipe                       = Pipe;
            this.isServer                   = IsServer;
            this.vC                         = V_C;
            this.vS                         = V_S;
            this.hostKeys                   = HostKeys;
            this.verifyHostKey              = VerifyHostKey;
            this.ciphers                    = Ciphers;
            this.macs                       = Macs;
            this.keyExchanges               = KeyExchanges;
            this.hostKeyAlgorithms          = HostKeyAlgorithms;
            this.serverSignatureAlgorithms  = ServerSignatureAlgorithms ?? SshExtensionNames.DefaultServerSignatureAlgorithms;

            // Before the first NEWKEYS everything travels in the clear (cipher "none", no MAC).
            this.sendCipher         = NullTransportCipher.Instance;
            this.receiveCipher      = NullTransportCipher.Instance;
            this.lastKeyExchange    = TimeProvider.System.GetTimestamp();

        }

        #endregion


        #region (static) ClientHandshakeAsync(Pipe, ...)

        /// <summary>
        /// Connect as the client: version exchange, then the initial key exchange, returning an
        /// established transport ready for encrypted traffic and later rekeys.
        /// </summary>
        /// <param name="RequireStrictKex">End the connection with an <see cref="SshStrictKexRequiredException"/>
        /// where the server does not signal strict KEX.</param>
        public static async ValueTask<SshTransport> ClientHandshakeAsync(IDuplexPipe               Pipe,
                                                                         SshIdentificationString?  LocalIdentification  = null,
                                                                         Func<Byte[], Boolean>?    VerifyHostKey        = null,
                                                                         String[]?                 Ciphers              = null,
                                                                         String[]?                 Macs                 = null,
                                                                         String[]?                 KeyExchanges         = null,
                                                                         String[]?                 HostKeyAlgorithms    = null,
                                                                         Boolean                   RequireStrictKex     = false,
                                                                         CancellationToken         CancellationToken    = default)
        {

            var localId  = LocalIdentification ?? SshIdentificationString.Default;
            await SshVersionExchange.WriteAsync(Pipe.Output, localId, CancellationToken).ConfigureAwait(false);
            var remote   = await SshVersionExchange.ReadAsync(Pipe.Input, CancellationToken).ConfigureAwait(false);

            var transport = new SshTransport(Pipe, IsServer: false, localId.ToWireBytes(), remote.WireBytes,
                                             HostKeys: null, VerifyHostKey, Ciphers, Macs, KeyExchanges, HostKeyAlgorithms,
                                             ServerSignatureAlgorithms: null, RequireStrictKex) {
                                 PeerIdentification = remote.Identification
                             };

            await transport.PerformKeyExchangeAsync(IsInitial: true, PeerKexInit: null, CancellationToken).ConfigureAwait(false);

            return transport;

        }

        #endregion

        #region (static) ServerHandshakeAsync(Pipe, HostKey,  ...)

        /// <summary>
        /// Accept as the server: version exchange, then the initial key exchange, returning an
        /// established transport ready for encrypted traffic and later rekeys.
        /// </summary>
        public static ValueTask<SshTransport> ServerHandshakeAsync(IDuplexPipe               Pipe,
                                                                   ISshHostKey               HostKey,
                                                                   SshIdentificationString?  LocalIdentification        = null,
                                                                   String[]?                 Ciphers                    = null,
                                                                   String[]?                 Macs                       = null,
                                                                   String[]?                 KeyExchanges               = null,
                                                                   String[]?                 ServerSignatureAlgorithms  = null,
                                                                   Int32?                    MaxPacketLength            = null,
                                                                   Boolean                   RequireStrictKex           = false,
                                                                   CancellationToken         CancellationToken          = default)

            => ServerHandshakeAsync(Pipe, [ HostKey ], LocalIdentification, Ciphers, Macs, KeyExchanges,
                                    ServerSignatureAlgorithms, MaxPacketLength, RequireStrictKex, CancellationToken);

        #endregion

        #region (static) ServerHandshakeAsync(Pipe, HostKeys, ...)

        /// <summary>
        /// Accept as the server with several host keys: every key's algorithms are offered, and the one
        /// the client picks decides the key that signs - the first that can, so for two keys of the same
        /// kind the earlier one. That key then stays the host key for the life of the connection.
        /// </summary>
        /// <param name="RequireStrictKex">End the connection with an <see cref="SshStrictKexRequiredException"/>
        /// where the client does not signal strict KEX.</param>
        public static async ValueTask<SshTransport> ServerHandshakeAsync(IDuplexPipe                 Pipe,
                                                                         IReadOnlyList<ISshHostKey>  HostKeys,
                                                                         SshIdentificationString?    LocalIdentification        = null,
                                                                         String[]?                   Ciphers                    = null,
                                                                         String[]?                   Macs                       = null,
                                                                         String[]?                   KeyExchanges               = null,
                                                                         String[]?                   ServerSignatureAlgorithms  = null,
                                                                         Int32?                      MaxPacketLength            = null,
                                                                         Boolean                     RequireStrictKex           = false,
                                                                         CancellationToken           CancellationToken          = default)
        {

            if (HostKeys.Count == 0)
                throw new ArgumentException("A server needs at least one host key!", nameof(HostKeys));

            var localId  = LocalIdentification ?? SshIdentificationString.Default;
            await SshVersionExchange.WriteAsync(Pipe.Output, localId, CancellationToken).ConfigureAwait(false);
            var remote   = await SshVersionExchange.ReadAsync(Pipe.Input, CancellationToken, LinesBefore: false).ConfigureAwait(false);

            var transport = new SshTransport(Pipe, IsServer: true, remote.WireBytes, localId.ToWireBytes(),
                                             HostKeys, VerifyHostKey: null, Ciphers, Macs, KeyExchanges, HostKeyAlgorithms: null,
                                             ServerSignatureAlgorithms, RequireStrictKex) {
                                 PeerIdentification      = remote.Identification,
                                 MaxInboundPacketLength  = MaxPacketLength ?? SshPacketFraming.MaxPacketLength
                             };

            await transport.PerformKeyExchangeAsync(IsInitial: true, PeerKexInit: null, CancellationToken).ConfigureAwait(false);

            return transport;

        }

        #endregion


        #region SendPacketAsync(Payload, CancellationToken)

        /// <summary>
        /// Frame, encrypt and flush one packet under the current send cipher, advancing the send
        /// sequence number. Serialized against every other send and against a key exchange in flight,
        /// so a caller may send from any task without coordinating with the rest.
        /// </summary>
        /// <remarks>
        /// During a key exchange the packet is queued and written after our NEWKEYS, under the new
        /// keys; the call returns once it is queued. Channel data waits for the exchange to end
        /// instead, and a DISCONNECT goes out at once - it may end an exchange.
        /// </remarks>
        public ValueTask SendPacketAsync(ReadOnlyMemory<Byte> Payload, CancellationToken CancellationToken = default)
            => SendPacketCoreAsync(Payload, BeforeWrite: null, CancellationToken);

        internal async ValueTask SendPacketCoreAsync(ReadOnlyMemory<Byte> Payload, Action? BeforeWrite, CancellationToken CancellationToken, Action? Written = null)
        {

            while (true)
            {

                await sendLock.WaitAsync(CancellationToken).ConfigureAwait(false);

                Task? exchangeOver = null;

                try
                {

                    BeforeWrite?.Invoke();

                    lock (kexGate)
                    {
                        if (sendsHeld && !(Payload.Length > 0 && Payload.Span[0] == (Byte) SshMessageNumber.Disconnect))
                        {

                            if (Payload.Length > 0 &&
                                Payload.Span[0] is (Byte) SshMessageNumber.ChannelData or (Byte) SshMessageNumber.ChannelExtendedData)
                                exchangeOver = sendsReleased.Task;

                            else
                            {
                                if (heldBytes + Payload.Length > MaxHeldBytes)
                                    throw new SshWireException($"Outbound rekey queue exceeded {MaxHeldBytes} bytes while waiting for the peer to finish key exchange.");
                                var copy = Payload.ToArray();
                                held.Enqueue(copy);
                                heldBytes += copy.Length;
                                Written?.Invoke();
                                return;
                            }

                        }
                    }

                    if (exchangeOver is null)
                    {

                        await WritePacketAsync(Payload, CancellationToken, Written).ConfigureAwait(false);

                        // Only connection-protocol traffic starts a rekey: not a KEX message, not a
                        // DISCONNECT, and not authentication, which RekeyLimits is not armed for anyway.
                        if (Payload.Length > 0 && Payload.Span[0] >= (Byte) SshMessageNumber.GlobalRequest && IsRekeyDue)
                            await TrySendKexInitAsync(CancellationToken).ConfigureAwait(false);

                        return;

                    }

                }
                finally
                {
                    sendLock.Release();
                }

                await exchangeOver.WaitAsync(CancellationToken).ConfigureAwait(false);

            }

        }

        /// <summary>
        /// The write itself, for callers that hold <c>sendLock</c> already.
        /// </summary>
        private async ValueTask WritePacketAsync(ReadOnlyMemory<Byte> Payload, CancellationToken CancellationToken = default, Action? Written = null)
        {

            if (outputClosed)
                throw new SshConnectionClosedException("The connection is closed: nothing more is sent on it.");

            if (KeyExchangeCount > 0 && Interlocked.Read(ref packetsSentSinceKex) >= HardMaxPacketsPerKey)
                throw new SshWireException("Refusing to send further packets: approaching 2^32 per-key nonce wrap limit without rekey.");

            SshPacketFraming.WritePacket(pipe.Output, sendCipher, Payload.Span, sendSequenceNumber, sendMac);

            // Counted once it is sealed into the pipe, not once it is flushed: a flush cut off by its
            // token leaves the packet in the pipe, and it goes out with the next flush - which carried
            // it under the same number, and the peer read the next packet with the wrong one.
            unchecked { sendSequenceNumber++; }   // wraps at 2^32 (RFC 4253 §6.4)

            Interlocked.Add      (ref bytesSentSinceKex, Payload.Length);
            Interlocked.Increment(ref packetsSentSinceKex);

            Written?.Invoke();

            // A flush that comes back canceled, though not by this token, has written nothing - and
            // nothing else will flush this packet where the peer now waits for it. The writer of a
            // socket's pipe, a StreamPipeWriter, has such flushes: FlushAsync(token) registers the
            // token to cancel a token source of the writer's own, which it resets only after a flush
            // that ended in a cancellation. A token canceled just after its flush succeeded - the EOF
            // of a channel the peer is closing - leaves that source canceled, and the flush of the
            // next packet comes back canceled. A CHANNEL_OPEN_CONFIRMATION then stayed in the pipe,
            // and the client waited for it for ever. A second flush has a fresh source and writes.
            // A flush canceled by this token throws, and the packet goes with the next, as above.
            for (var attempt = 0; (await pipe.Output.FlushAsync(CancellationToken).ConfigureAwait(false)).IsCanceled; attempt++)
            {
                if (attempt >= 3)
                    throw new SshWireException("The pipe's writer canceled every flush of a packet it holds.");
            }

        }

        /// <summary>
        /// One packet of the key exchange: written past the queue that holds everything else.
        /// </summary>
        private async ValueTask WriteExchangePacketAsync(ReadOnlyMemory<Byte> Payload, CancellationToken CancellationToken)
        {

            await sendLock.WaitAsync(CancellationToken).ConfigureAwait(false);

            try     { await WritePacketAsync(Payload, CancellationToken).ConfigureAwait(false); }
            finally { sendLock.Release(); }

        }

        #endregion

        #region CloseOutputAsync(Within = null)

        /// <summary>
        /// Close the sending half: once the send in flight is done with the pipe - or, where it is not
        /// within the given time, once the connection is cut off under it - the pipe's writer is
        /// completed, and every send after is refused without touching it.
        /// </summary>
        /// <remarks>
        /// Completing a pipe writer gives its buffers back to the pool, and the pool is shared by every
        /// connection of the process. Completed while a window adjust or a DISCONNECT was still being
        /// written into it, a buffer went back in use - or twice - and a later connection of another
        /// test read a packet whose bytes had changed after they were sealed: a bad Poly1305 tag.
        ///
        /// Completing it also writes what a cancelled send left in the pipe, without a token and for as
        /// long as it takes. So that has the same limit, and the connection is cut off after it: a peer
        /// that took nothing more, over a link that stood, held up whoever closed the connection for ever.
        /// </remarks>
        /// <param name="Within">How long the send in flight is waited for, and how long what is left in
        /// the pipe has to leave - each first, and again after the connection is cut off; two seconds
        /// where nothing is said.</param>
        public async ValueTask CloseOutputAsync(TimeSpan? Within = null)
        {

            if (Interlocked.Exchange(ref closingOutput, 1) == 1)
                return;

            var within  = Within ?? TimeSpan.FromSeconds(2);
            var held    = await TakeSendLock(within).ConfigureAwait(false);

            if (!held && pipe is DuplexPipe { Abort: { } abort })
            {

                try   { abort(); }
                catch { }

                held = await TakeSendLock(within).ConfigureAwait(false);

            }

            // A send that will not end even now keeps its buffers: never given back, rather than
            // given back under it.
            if (!held)
                return;

            try
            {

                outputClosed = true;

                var completing = pipe.Output.CompleteAsync().AsTask();

                if (!await EndsWithin(completing, within).ConfigureAwait(false) &&
                    pipe is DuplexPipe { Abort: { } cut })
                {

                    try   { cut(); }
                    catch { }

                    await EndsWithin(completing, within).ConfigureAwait(false);

                }

            }
            finally
            {
                sendLock.Release();
            }

        }

        private Task<Boolean> TakeSendLock(TimeSpan Within)
            => sendLock.WaitAsync(Within);

        // However it ended: what could not be written any more is nobody's concern.
        private static async Task<Boolean> EndsWithin(Task Task, TimeSpan Within)
        {

            _ = Task.ContinueWith(static ended => _ = ended.Exception,
                                  CancellationToken.None,
                                  TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                                  TaskScheduler.Default);

            return await System.Threading.Tasks.Task.WhenAny(Task, System.Threading.Tasks.Task.Delay(Within)).ConfigureAwait(false) == Task;

        }

        #endregion

        #region (internal) ReceiveMessageAsync(CancellationToken)

        /// <summary>
        /// As <see cref="ReceivePacketAsync"/>, for whoever waits for one certain message: an
        /// SSH_MSG_DISCONNECT in its place is an <see cref="SshDisconnectedException"/> with the peer's reason,
        /// not a message that was not expected.
        /// </summary>
        internal async ValueTask<Byte[]> ReceiveMessageAsync(CancellationToken CancellationToken = default)
        {

            var payload = await ReceivePacketAsync(CancellationToken).ConfigureAwait(false);

            return SshDisconnectedException.From(payload) is SshDisconnectedException disconnected
                       ? throw disconnected
                       : payload;

        }

        #endregion

        #region (internal) SendUnimplementedAsync(SequenceNumber, CancellationToken)

        /// <summary>
        /// Answer a message we do not know, as RFC 4253, section 11.4 requires: with the sequence number of
        /// the packet it came in.
        /// </summary>
        internal ValueTask SendUnimplementedAsync(UInt32 SequenceNumber, CancellationToken CancellationToken = default)
        {
            var payload = new Byte[5];
            payload[0]  = (Byte) SshMessageNumber.Unimplemented;
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(1), SequenceNumber);
            return SendPacketAsync(payload, CancellationToken);
        }

        #endregion

        #region ReceivePacketAsync(CancellationToken)

        /// <summary>
        /// Read, decrypt and authenticate one packet under the current receive cipher, advancing the
        /// receive sequence number.
        ///
        /// <para>
        /// SSH_MSG_IGNORE, SSH_MSG_DEBUG and SSH_MSG_UNIMPLEMENTED are consumed here rather than handed
        /// on: RFC 4253 §11 lets a peer send them <i>at any time</i>, so every caller would otherwise have
        /// to skip them and any that forgot would break against peers that use them — AsyncSSH, for one,
        /// pads authentication with SSH_MSG_IGNORE to blunt traffic analysis.
        /// </para>
        ///
        /// <para>
        /// The exception is strict KEX: while a key exchange is in flight it requires that no unexpected
        /// packet is tolerated, explicitly including these three, because silently dropping them is what
        /// let Terrapin (CVE-2023-48795) shift the sequence numbers. There they are fatal instead.
        /// </para>
        ///
        /// <para>
        /// From the peer's KEXINIT to its NEWKEYS, anything but the key exchange is refused with an
        /// <see cref="SshWireException"/>, as RFC 4253 §7.1 forbids the peer to send it - connection
        /// traffic, a service request, a second KEXINIT. OpenSSH 10.4 disconnects a peer that sends
        /// non-KEX messages during a re-exchange; so do we.
        /// </para>
        /// </summary>
        public async ValueTask<Byte[]> ReceivePacketAsync(CancellationToken CancellationToken = default)
        {

            // What arrived while an exchange we started waited for the peer's KEXINIT, in order, once
            // that exchange is over.
            lock (kexGate)
            {
                if (deferred.Count > 0 && pendingLocalKexInit is null && !peerKexInitSeen)
                {
                    var held = deferred.Dequeue();
                    deferredBytes             -= held.Payload.Length;
                    LastReceivedSequenceNumber = held.SequenceNumber;
                    return held.Payload;
                }
            }

            try
            {

                using var readCts = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken, rekeyTimeoutCts.Token);

                while (true)
                {

                    Byte[] payload;
                    try
                    {
                        payload = await SshPacketFraming.ReadPacketAsync(pipe.Input, receiveCipher, receiveSequenceNumber, receiveMac, readCts.Token, MaxInboundPacketLength).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (rekeyTimeoutCts.IsCancellationRequested && !CancellationToken.IsCancellationRequested)
                    {
                        throw new SshWireException($"Key re-exchange timed out after {RekeyTimeout.TotalSeconds:0.#}s.");
                    }

                    var sequenceNumber = receiveSequenceNumber;
                    unchecked { receiveSequenceNumber++; }

                    Interlocked.Add   (ref bytesReceivedSinceKex, payload.Length);
                    var receivedCount = Interlocked.Increment(ref packetsReceivedSinceKex);
                    if (KeyExchangeCount > 0 && receivedCount >= HardMaxPacketsPerKey)
                        throw new SshWireException("Peer exceeded 2^32 per-key packet safety ceiling without rekeying.");

                    if (payload.Length < 1)
                        throw new SshWireException("The peer sent an empty packet, without even a message number!");

                    var messageNumber = (SshMessageNumber) payload[0];

                    if (messageNumber == SshMessageNumber.KexInit)
                    {
                        lock (kexGate)
                        {

                            if (peerKexInitSeen)
                                throw RefusedDuringKeyExchange(payload[0]);

                            peerKexInitSeen = true;

                        }
                        return payload;
                    }

                    if (messageNumber is SshMessageNumber.Ignore or SshMessageNumber.Debug or SshMessageNumber.Unimplemented)
                    {

                        if (keyExchangeInProgress && (strictKex || (requireStrictKex && KeyExchangeCount == 0)))
                            throw new SshWireException($"Strict KEX forbids {messageNumber} ({payload[0]}) during a key exchange.");

                        if (messageNumber == SshMessageNumber.Unimplemented && payload.Length >= 5 && PeerDidNotKnow is { } peerDidNotKnow)
                        {
                            try   { peerDidNotKnow(System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(1))); }
                            catch { }
                        }

                        continue;

                    }

                    // The exchange would refuse it as well, but naming the packet it expected instead -
                    // "Expected SSH_MSG_KEX_ECDH_REPLY" says nothing about a peer that sent channel data.
                    if (!AllowedDuringKeyExchange(payload[0]))
                    {
                        lock (kexGate)
                        {
                            if (peerKexInitSeen)
                                throw RefusedDuringKeyExchange(payload[0]);
                        }
                    }

                    // Sent before the peer saw our KEXINIT, so legal (RFC 4253 §7.1) - but not to be
                    // acted on until the exchange is over. A DISCONNECT is the exception: it ends it.
                    if (messageNumber != SshMessageNumber.Disconnect)
                    {
                        lock (kexGate)
                        {
                            if (pendingLocalKexInit is not null && !peerKexInitSeen)
                            {

                                deferred.Enqueue((payload, sequenceNumber));
                                deferredBytes += payload.Length;

                                if (deferredBytes > MaxDeferredBytes)
                                    throw new SshWireException($"The peer sent {deferredBytes} bytes without answering our KEXINIT.");

                                continue;

                            }
                        }
                    }

                    // A connection that mostly receives sends too little for the check on the send path
                    // to come round in time, so the reader looks as well - as OpenSSH's does.
                    if (payload[0] >= (Byte) SshMessageNumber.GlobalRequest && IsRekeyDue)
                        await TryStartRekeyFromReceiveAsync(CancellationToken).ConfigureAwait(false);

                    LastReceivedSequenceNumber = sequenceNumber;

                    return payload;

                }

            }
            catch
            {
                AbandonPendingExchange();
                throw;
            }

        }

        /// <summary>
        /// What RFC 4253 §7.1 lets a party send between its KEXINIT and its NEWKEYS: the generic transport
        /// messages (1-19) but for SERVICE_REQUEST, SERVICE_ACCEPT and EXT_INFO (RFC 8308 §2.4 forbids
        /// EXT_INFO before NEWKEYS), the algorithm negotiation messages (20-29) but for a further KEXINIT,
        /// and those of the key exchange method (30-49).
        /// </summary>
        private static Boolean AllowedDuringKeyExchange(Byte MessageNumber)
            => MessageNumber is >= 1  and <= 19 and not (Byte) SshMessageNumber.ServiceRequest
                                                and not (Byte) SshMessageNumber.ServiceAccept
                                                and not (Byte) SshMessageNumber.ExtInfo ||
               MessageNumber is >= 21 and <= 49;

        private static SshWireException RefusedDuringKeyExchange(Byte MessageNumber)
            => new ($"The peer sent {(SshMessageNumber) MessageNumber} ({MessageNumber}) during its key exchange, which RFC 4253 §7.1 forbids.");

        /// <summary>
        /// Start a rekey from the reader - but only if sendLock is free this instant: a busy lock means
        /// a sender is at it, and its own check comes next. The packet that tipped the limit is handed
        /// out as usual; whatever its handling sends is queued behind our KEXINIT.
        /// </summary>
        private async ValueTask TryStartRekeyFromReceiveAsync(CancellationToken CancellationToken)
        {

            if (!sendLock.Wait(0))
                return;

            try     { await TrySendKexInitAsync(CancellationToken).ConfigureAwait(false); }
            finally { sendLock.Release(); }

        }

        /// <summary>
        /// The receiving side is gone while our KEXINIT waited for an answer, so the exchange will never
        /// end: let the sends it held go - they meet a dead connection, rather than a queue that is never
        /// written.
        /// </summary>
        private void AbandonPendingExchange()
        {

            lock (kexGate)
            {
                if (pendingLocalKexInit is not null && !peerKexInitSeen)
                {
                    pendingLocalKexInit = null;
                    ReleaseHeldSends();
                }
            }

        }

        /// <summary>
        /// Under kexGate: from now on, what is sent waits in <c>held</c> until the exchange is over.
        /// </summary>
        private void HoldSends()
        {
            if (!sendsHeld)
            {
                sendsHeld      = true;
                sendsReleased  = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                if (KeyExchangeCount > 0 && RekeyTimeout > TimeSpan.Zero)
                    try { rekeyTimeoutCts.CancelAfter(RekeyTimeout); } catch (ObjectDisposedException) { }
            }
        }

        /// <summary>
        /// Under kexGate: drop what was held - the exchange failed, so it can not be sent - and let
        /// sends through again.
        /// </summary>
        private void ReleaseHeldSends()
        {
            held.Clear();
            heldBytes      = 0;
            sendsHeld      = false;
            try { rekeyTimeoutCts.CancelAfter(Timeout.InfiniteTimeSpan); } catch (ObjectDisposedException) { }
            sendsReleased.TrySetResult();
        }

        /// <summary>
        /// With sendLock held, after our NEWKEYS: write what was held, in order and under the new keys,
        /// then let sends through again. Nothing can come in between: a sender takes sendLock first.
        /// </summary>
        private async ValueTask FlushHeldSendsAsync(CancellationToken CancellationToken)
        {
            while (true)
            {

                Byte[] next;

                lock (kexGate)
                {

                    if (held.Count == 0)
                    {
                        heldBytes      = 0;
                        sendsHeld      = false;
                        try { rekeyTimeoutCts.CancelAfter(Timeout.InfiniteTimeSpan); } catch (ObjectDisposedException) { }
                        sendsReleased.TrySetResult();
                        return;
                    }

                    next       = held.Dequeue();
                    heldBytes -= next.Length;

                }

                await WritePacketAsync(next, CancellationToken).ConfigureAwait(false);

            }
        }

        #endregion


        #region RekeyAsync(CancellationToken)

        /// <summary>
        /// Initiate a key re-exchange: send a fresh KEXINIT and run the exchange, installing new keys
        /// while keeping the original session id. Both peers may initiate simultaneously (each sends its
        /// KEXINIT and reads the other's) — the standard symmetric case.
        /// </summary>
        public ValueTask RekeyAsync(CancellationToken CancellationToken = default)
            => PerformKeyExchangeAsync(IsInitial: false, PeerKexInit: null, CancellationToken);

        #endregion

        #region RespondToRekeyAsync(PeerKexInit, CancellationToken)

        /// <summary>
        /// Respond to a peer-initiated rekey whose KEXINIT has already been read from the stream (e.g.
        /// by a receive loop): send our own KEXINIT and run the exchange using the peer's KEXINIT.
        /// </summary>
        /// <param name="PeerKexInit">The peer's KEXINIT payload that triggered the rekey.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        public ValueTask RespondToRekeyAsync(Byte[] PeerKexInit, CancellationToken CancellationToken = default)
            => PerformKeyExchangeAsync(IsInitial: false, PeerKexInit, CancellationToken);

        #endregion

        #region StartRekeyAsync(CancellationToken)

        /// <summary>
        /// Start a key re-exchange while another task keeps receiving: send our KEXINIT and leave the
        /// rest to the receive loop, which completes the exchange when the peer's KEXINIT arrives (by
        /// passing it to <see cref="RespondToRekeyAsync"/>). Until our NEWKEYS, what is sent is queued.
        /// </summary>
        /// <returns>False when an exchange is already under way, and nothing was sent.</returns>
        public async ValueTask<Boolean> StartRekeyAsync(CancellationToken CancellationToken = default)
        {

            await sendLock.WaitAsync(CancellationToken).ConfigureAwait(false);

            try     { return await TrySendKexInitAsync(CancellationToken).ConfigureAwait(false); }
            finally { sendLock.Release(); }

        }

        #endregion

        #region (private) TrySendKexInitAsync(CancellationToken)

        /// <summary>
        /// With sendLock held: send our KEXINIT unless an exchange is already under way, and hold what is
        /// sent after it until the exchange is over. Says whether this started the exchange.
        /// </summary>
        private async ValueTask<Boolean> TrySendKexInitAsync(CancellationToken CancellationToken)
        {

            lock (kexGate)
            {

                if (outputClosed || KeyExchangeCount == 0 || peerKexInitSeen || pendingLocalKexInit is not null)
                    return false;

                // Before the write, not after: the reader may take the exchange over the moment the
                // peer's KEXINIT is in, and from our KEXINIT on, nothing else may go out.
                HoldSends();

            }

            var kexInit = LocalKexInit().Encode();

            try
            {
                await WritePacketAsync(kexInit, CancellationToken).ConfigureAwait(false);
            }
            catch
            {
                lock (kexGate)
                    ReleaseHeldSends();
                throw;
            }

            lock (kexGate)
            {

                pendingLocalKexInit = kexInit;

                // The peer's KEXINIT was read while ours was being written: the reader is already waiting
                // for sendLock to run the exchange, and finds ours there once it has it.
                return !peerKexInitSeen;

            }

        }

        #endregion

        #region (private) LocalKexInit()

        // A server offers only what its host keys can sign: at first every key's algorithms, in the order
        // the keys were given, and once a key is chosen only that key's - a rekey must not swap the host
        // key under the client (OpenSSH's client drops the connection if it does).
        private KexInitMessage LocalKexInit()
            => KexInitMessage.CreateLocal(isServer, ciphers, macs, keyExchanges,
                                          isServer ? OfferedHostKeyAlgorithms() : hostKeyAlgorithms,
                                          Initial: KeyExchangeCount == 0);

        private String[] OfferedHostKeyAlgorithms()
            => hostKey is not null
                   ? [.. hostKey.AlgorithmNames]
                   : [.. hostKeys!.SelectMany(key => key.AlgorithmNames).Distinct(StringComparer.Ordinal)];

        #endregion

        #region (private) SelectHostKey(Algorithm)

        // The first key that signs the negotiated algorithm: two keys of the same kind (an old and a new
        // Ed25519 key during a rotation) are told apart by their order, as in sshd_config.
        private ISshHostKey SelectHostKey(String Algorithm)

            => hostKeys!.FirstOrDefault(key => key.AlgorithmNames.Contains(Algorithm, StringComparer.Ordinal))
                   ?? throw new SshWireException($"No host key signs the negotiated algorithm '{Algorithm}'!");

        #endregion


        #region (private) PerformKeyExchangeAsync(IsInitial, PeerKexInit, CancellationToken)

        private async ValueTask PerformKeyExchangeAsync(Boolean            IsInitial,
                                                        Byte[]?            PeerKexInit,
                                                        CancellationToken  CancellationToken)
        {

            // Marks the window in which strict KEX refuses SSH_MSG_IGNORE / DEBUG / UNIMPLEMENTED
            // instead of skipping them (see ReceivePacketAsync).
            keyExchangeInProgress = true;

            var completed = false;
            SshTransportCipher? newSendCipher    = null;
            SshTransportCipher? newReceiveCipher = null;
            ISshMac?            newSendMac       = null;
            ISshMac?            newReceiveMac    = null;
            Byte[]?             kEncoded         = null;

            CancellationTokenSource? rekeyCts = null;
            var kexToken = CancellationToken;
            if (!IsInitial && RekeyTimeout > TimeSpan.Zero)
            {
                rekeyCts = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
                rekeyCts.CancelAfter(RekeyTimeout);
                kexToken = rekeyCts.Token;
            }

            try
            {

            // 1. Send our KEXINIT - unless an exchange we started has sent it already. Asked under
            //    sendLock: a sender may be writing ours this very moment, and sets it once it has. From
            //    here to our NEWKEYS, what others send is held (see the field's remark).
            KexInitMessage localKexInit;
            Byte[]         iLocal;

            await sendLock.WaitAsync(kexToken).ConfigureAwait(false);

            try
            {

                Byte[]? alreadySent;

                lock (kexGate)
                {
                    alreadySent = pendingLocalKexInit;
                    HoldSends();
                }

                if (alreadySent is not null)
                {
                    iLocal        = alreadySent;
                    localKexInit  = KexInitMessage.Decode(iLocal);
                }
                else
                {
                    localKexInit  = LocalKexInit();
                    iLocal        = localKexInit.Encode();
                    await WritePacketAsync(iLocal, kexToken).ConfigureAwait(false);
                }

            }
            finally
            {
                sendLock.Release();
            }

            // 2. Obtain the peer's KEXINIT (already read on a peer-initiated rekey, else read it now).
            var iRemote = PeerKexInit ?? await ReceiveMessageAsync(kexToken).ConfigureAwait(false);
            if (iRemote.Length < 1 || iRemote[0] != (Byte) SshMessageNumber.KexInit)
                throw new SshWireException($"Expected SSH_MSG_KEXINIT (20) to start the key exchange, but found message number {(iRemote.Length > 0 ? iRemote[0] : -1)}!");

            var remoteKexInit = KexInitMessage.Decode(iRemote);

            // I_C is always the client's KEXINIT, I_S the server's.
            var (iC, iS)   = isServer ? (iRemote, iLocal) : (iLocal, iRemote);
            var clientInit = isServer ? remoteKexInit : localKexInit;
            var serverInit = isServer ? localKexInit  : remoteKexInit;

            var negotiated = AlgorithmNegotiation.Negotiate(clientInit, serverInit, WeAreServer: isServer);
            SshKexCore.EnsureSupported(negotiated);

            // A side that requires strict KEX ends a connection whose peer did not signal it in its first
            // KEXINIT, before anything is authenticated over it - Terrapin truncates exactly that start.
            if (IsInitial && requireStrictKex && !negotiated.StrictKex)
                throw new SshStrictKexRequiredException(isServer);

            // Strict KEX is agreed by the first exchange and holds for the connection. OpenSSH's PROTOCOL
            // §1.9 calls its marker "only valid in the initial SSH2_MSG_KEXINIT", to be ignored after, and
            // OpenSSH sends it only there - so negotiated afresh on a rekey with OpenSSH it came out
            // false: we stopped resetting the sequence numbers after NEWKEYS while OpenSSH went on
            // resetting them, and our first packet under the new keys was "Connection corrupted".
            //
            // On the initial exchange, strict KEX also requires SSH_MSG_KEXINIT to be the very first packet
            // (sequence number 0) — catching any IGNORE / DEBUG / UNIMPLEMENTED injected ahead of it — and
            // forbids them for the rest of the exchange up to NEWKEYS, so `strictKex` is latched right here
            // rather than waiting for `algorithms = negotiated` after NEWKEYS.
            if (IsInitial)
            {

                if (negotiated.StrictKex && packetsReceivedSinceKex != 1)
                    throw new SshWireException(
                        $"Strict KEX requires SSH_MSG_KEXINIT to be the first packet (sequence number 0), " +
                        $"but {packetsReceivedSinceKex - 1} packet(s) preceded it.");

                strictKex = negotiated.StrictKex;

            }
            else
                negotiated = negotiated with { StrictKex = strictKex };

            // RFC 4253 §7.1: a peer may append a *guessed* first key-exchange packet to its KEXINIT. If the
            // guess turns out wrong it must be read and discarded, otherwise the next read would parse a
            // packet meant for a different algorithm. Dropbear guesses on every connection, so without
            // this its clients only ever interoperate on whichever method they happen to prefer.
            if (remoteKexInit.FirstKexPacketFollows &&
                !KexInitMessage.GuessWasCorrect(remoteKexInit, negotiated.KeyExchange, negotiated.HostKey, negotiated.KexGuess2))
            {

                // Discarded unread - so it had better be what it claims to be, a key exchange method's
                // packet, and not connection traffic that would vanish in its place.
                var guess = await ReceiveMessageAsync(kexToken).ConfigureAwait(false);

                if (guess.Length < 1 || guess[0] is < 30 or > 49)
                    throw new SshWireException(
                              $"The peer announced a guessed key exchange packet, but sent " +
                              $"{(guess.Length > 0 ? $"{(SshMessageNumber) guess[0]} ({guess[0]})" : "an empty packet")} instead.");

            }

            // 3. The method-specific exchange (client sends INIT, server replies) — shared with the
            //    initial handshake. e/f (classic DH) or Q_C/Q_S (ECDH) are carried transparently.
            using var kex = SshKeyExchange.Create(negotiated.KeyExchange);

            Byte[] kS, h;

            if (isServer)
            {

                var initPayload      = await ReceiveMessageAsync(kexToken).ConfigureAwait(false);
                var qC               = SshKexCore.ParseEcdhInit(initPayload);
                var (qS, rawSecret)  = kex.ServerRespond(qC);

                try   { kEncoded = kex.EncodeSharedSecret(rawSecret); }
                finally { CryptographicOperations.ZeroMemory(rawSecret); }
                // The client picked the algorithm, and with it the key: the first exchange fixes it for
                // the connection, a rekey offered nothing else (LocalKexInit).
                hostKey       ??= SelectHostKey(negotiated.HostKey);

                kS              = hostKey.PublicKeyBlob;
                h               = ExchangeHashCalc.Compute(kex.HashAlgorithm, vC, vS, iC, iS, kS, qC, qS, kEncoded);

                var signature   = hostKey.Sign(negotiated.HostKey, h);
                await WriteExchangePacketAsync(SshKexCore.BuildEcdhReply(kS, qS, signature), kexToken).ConfigureAwait(false);

            }
            else
            {

                var qC          = kex.StartClient();
                await WriteExchangePacketAsync(SshKexCore.BuildEcdhInit(qC), kexToken).ConfigureAwait(false);

                var reply                   = await ReceiveMessageAsync(kexToken).ConfigureAwait(false);
                var (kServer, qS, sigBlob)  = SshKexCore.ParseEcdhReply(reply);
                kS                          = kServer;

                var rawSecret   = kex.ClientFinish(qS);
                try   { kEncoded = kex.EncodeSharedSecret(rawSecret); }
                finally { CryptographicOperations.ZeroMemory(rawSecret); }
                h               = ExchangeHashCalc.Compute(kex.HashAlgorithm, vC, vS, iC, iS, kS, qC, qS, kEncoded);

                // Bound to the negotiated algorithm, as OpenSSH binds it: the key must be of its type and
                // the signature of its hash - not merely some valid signature by some key.
                if (!SshSignature.Verify(kS, h, sigBlob, negotiated.HostKey))
                    throw new SshWireException($"The server's host-key signature over the exchange hash is invalid for the negotiated '{negotiated.HostKey}'!");

                // The host key was established by the first exchange; a rekey that presents another one
                // is refused rather than put to the policy again - as OpenSSH's client does.
                if (!IsInitial && !kS.AsSpan().SequenceEqual(serverHostKey))
                    throw new SshWireException("The server presented a different host key in a rekey than in the initial key exchange!");

                // The signature above only proves the peer holds the private half of the key it just
                // presented — possession, not identity. Without a verifier there is nothing binding that
                // key to the host we meant to reach, so a missing one must fail closed: silently
                // accepting would leave every connection open to a machine-in-the-middle.
                if (verifyHostKey is null)
                    throw new SshWireException("No host-key verification was supplied, so the server's identity cannot be established. "
                                               + "Pass a verifier (e.g. HostKeyPolicy.ForHost(host, port)), or SshHostKeyVerification.AcceptAnyUnsafe to skip it deliberately.");

                // A certificate the policy does not take - from no CA it trusts, say - may still carry a
                // key it knows on its own, pinned or in known_hosts, and that key is asked about next, as
                // OpenSSH retries "with plain key". The signature above was made by that very key.
                if (!verifyHostKey(kS) &&
                    !(SshCertificate.TryParse(kS, out var certificate) && verifyHostKey(certificate!.SubjectPublicKey)))
                    throw new SshHostKeyRejectedException(kS);

            }

            // 4. The session id is fixed by the FIRST exchange and reused as the KDF salt for rekeys.
            if (IsInitial)
                sessionId = h;

            var derive = SshKexCore.MakeDeriver(kex.HashAlgorithm, kEncoded, h, sessionId);

            // Directional keys: we send in our own direction and receive in the peer's.
            (newSendCipher, newSendMac) = isServer
                ? SshKexCore.BuildDirection(negotiated.CipherServerToClient, negotiated.MacServerToClient, derive, Kdf.KeyLetter.EncryptionKeyServerToClient, Kdf.KeyLetter.InitialIVServerToClient, Kdf.KeyLetter.IntegrityKeyServerToClient)
                : SshKexCore.BuildDirection(negotiated.CipherClientToServer, negotiated.MacClientToServer, derive, Kdf.KeyLetter.EncryptionKeyClientToServer, Kdf.KeyLetter.InitialIVClientToServer, Kdf.KeyLetter.IntegrityKeyClientToServer);

            (newReceiveCipher, newReceiveMac) = isServer
                ? SshKexCore.BuildDirection(negotiated.CipherClientToServer, negotiated.MacClientToServer, derive, Kdf.KeyLetter.EncryptionKeyClientToServer, Kdf.KeyLetter.InitialIVClientToServer, Kdf.KeyLetter.IntegrityKeyClientToServer)
                : SshKexCore.BuildDirection(negotiated.CipherServerToClient, negotiated.MacServerToClient, derive, Kdf.KeyLetter.EncryptionKeyServerToClient, Kdf.KeyLetter.InitialIVServerToClient, Kdf.KeyLetter.IntegrityKeyServerToClient);

            // 5. NEWKEYS: our own is the last packet under the old send keys; the peer's is the last
            //    under the old receive keys. Swap each direction independently, right after the boundary.
            var newKeysMessage = new Byte[] { (Byte) SshMessageNumber.NewKeys };

            await sendLock.WaitAsync(kexToken).ConfigureAwait(false);
            try
            {
                await WritePacketAsync(newKeysMessage, kexToken).ConfigureAwait(false);
                SwapSend(newSendCipher, newSendMac, negotiated.StrictKex);
                newSendCipher = null;
                newSendMac    = null;
            }
            finally
            {
                sendLock.Release();
            }

            var newKeys = await ReceiveMessageAsync(kexToken).ConfigureAwait(false);
            if (newKeys.Length < 1 || newKeys[0] != (Byte) SshMessageNumber.NewKeys)
                throw new SshWireException(
                          $"Expected SSH_MSG_NEWKEYS (21) to complete the key exchange, but found " +
                          $"{(newKeys.Length > 0 ? ((SshMessageNumber) newKeys[0]).ToString() : "an empty packet")}. " +
                          $"Negotiated {negotiated.KeyExchange} / {negotiated.HostKey}; the peer listed " +
                          $"{(remoteKexInit.KexAlgorithms.Length > 0 ? remoteKexInit.KexAlgorithms[0] : "-")} / " +
                          $"{(remoteKexInit.ServerHostKeyAlgorithms.Length > 0 ? remoteKexInit.ServerHostKeyAlgorithms[0] : "-")} first " +
                          $"and {(remoteKexInit.FirstKexPacketFollows ? "did" : "did not")} guess. " +
                          $"A peer rejecting our signature here means the two sides computed different exchange hashes.");
            SwapReceive(newReceiveCipher, newReceiveMac, negotiated.StrictKex);
            newReceiveCipher = null;
            newReceiveMac    = null;

            algorithms     = negotiated;
            exchangeHash   = h;
            serverHostKey  = kS;

            // The exporter of the connection rests on the first exchange alone, like the session id:
            // a rekey leaves it as it is.
            if (IsInitial)
                exporter   = SshExporter.Create(kex.HashAlgorithm, kEncoded, h, sessionId);

            KeyExchangeCount++;

            // Fresh keys: the limits count from here.
            Interlocked.Exchange(ref bytesSentSinceKex,       0);
            Interlocked.Exchange(ref bytesReceivedSinceKex,   0);
            Interlocked.Exchange(ref packetsSentSinceKex,     0);
            Interlocked.Exchange(ref packetsReceivedSinceKex, 0);
            Interlocked.Exchange(ref lastKeyExchange,         TimeProvider.System.GetTimestamp());

            completed = true;

            // 6. What was sent during the exchange goes out now, under the new keys - after
            //    SSH_MSG_EXT_INFO, which RFC 8308 §3.1 puts right after the server's first NEWKEYS
            //    (server-sig-algs; not repeated on rekeys).
            await sendLock.WaitAsync(kexToken).ConfigureAwait(false);
            try
            {

                if (IsInitial && isServer && negotiated.ExtensionInfo)
                {
                    var extInfo = ExtInfoMessage.ForServerSigAlgs(serverSignatureAlgorithms);
                    await WritePacketAsync(extInfo.Encode(), kexToken).ConfigureAwait(false);
                }

                await FlushHeldSendsAsync(kexToken).ConfigureAwait(false);

            }
            finally
            {
                sendLock.Release();
            }

            }
            catch (OperationCanceledException) when (rekeyCts is not null && rekeyCts.IsCancellationRequested && !CancellationToken.IsCancellationRequested)
            {
                throw new SshWireException($"Key re-exchange timed out after {RekeyTimeout.TotalSeconds:0.#}s.");
            }
            finally
            {

                rekeyCts?.Dispose();
                if (kEncoded         is not null) CryptographicOperations.ZeroMemory(kEncoded);
                if (newSendCipher    is not null) DisposeCipher(newSendCipher);
                if (newReceiveCipher is not null) DisposeCipher(newReceiveCipher);
                newSendMac?.Dispose();
                newReceiveMac?.Dispose();

                keyExchangeInProgress = false;

                lock (kexGate)
                {

                    pendingLocalKexInit  = null;
                    peerKexInitSeen      = false;

                    // A failed exchange: what it held can not be sent, and nothing may wait for it.
                    if (sendsHeld)
                        ReleaseHeldSends();

                }

            }

            if (completed && !IsInitial && Rekeyed is { } rekeyed)
            {
                try   { rekeyed(KeyExchangeCount); }
                catch { }
            }

        }

        #endregion

        #region TryHandleExtInfo(Payload)

        /// <summary>
        /// If <paramref name="Payload"/> is an SSH_MSG_EXT_INFO message, parse it and record the peer's
        /// extensions (e.g. "server-sig-algs"), returning true; otherwise leave state untouched and
        /// return false. A receive loop calls this on each packet so extension state stays transport-side.
        /// </summary>
        public Boolean TryHandleExtInfo(ReadOnlySpan<Byte> Payload)
        {

            if (Payload.Length < 1 || Payload[0] != (Byte) SshMessageNumber.ExtInfo)
                return false;

            var extInfo = ExtInfoMessage.Decode(Payload);

            foreach (var extension in extInfo.Extensions)
                peerExtensions[extension.Key] = extension.Value;

            return true;

        }

        #endregion

        #region (private) SwapSend / SwapReceive

        private void SwapSend(SshTransportCipher NewCipher, ISshMac? NewMac, Boolean StrictKex)
        {

            var oldCipher = sendCipher;
            var oldMac    = sendMac;

            sendCipher = NewCipher;
            sendMac    = NewMac;

            // Strict-KEX resets the sequence number to zero after every NEWKEYS (initial and subsequent).
            if (StrictKex)
                sendSequenceNumber = 0;

            DisposeCipher(oldCipher);
            oldMac?.Dispose();

        }

        private void SwapReceive(SshTransportCipher NewCipher, ISshMac? NewMac, Boolean StrictKex)
        {

            var oldCipher = receiveCipher;
            var oldMac    = receiveMac;

            receiveCipher = NewCipher;
            receiveMac    = NewMac;

            if (StrictKex)
                receiveSequenceNumber = 0;

            DisposeCipher(oldCipher);
            oldMac?.Dispose();

        }

        // Never dispose the shared "none" singleton (used before the first NEWKEYS).
        private static void DisposeCipher(SshTransportCipher Cipher)
        {
            if (!ReferenceEquals(Cipher, NullTransportCipher.Instance))
                Cipher.Dispose();
        }

        #endregion


        #region Dispose()

        /// <summary>
        /// Dispose the current directional ciphers and MACs and the exporter, wiping their key material.
        /// </summary>
        /// <remarks>
        /// A send still waiting for the send lock gets it in turn and is refused. The lock is not
        /// disposed: disposing a SemaphoreSlim drops whoever waits for it without an answer, and such a
        /// send waited for ever. It never had a wait handle, so there is nothing to free.
        /// </remarks>
        public void Dispose()
        {
            outputClosed = true;

            lock (kexGate)
            {
                try { rekeyTimeoutCts.CancelAfter(Timeout.InfiniteTimeSpan); } catch (ObjectDisposedException) { }
                if (sendsHeld)
                    ReleaseHeldSends();
            }

            var heldLock = sendLock.Wait(TimeSpan.FromMilliseconds(200));
            try
            {
                DisposeCipher(sendCipher);
                sendMac?.Dispose();
            }
            finally
            {
                if (heldLock)
                    sendLock.Release();
            }

            DisposeCipher(receiveCipher);
            receiveMac?.Dispose();
            exporter?.Dispose();
        }

        #endregion

    }

}
