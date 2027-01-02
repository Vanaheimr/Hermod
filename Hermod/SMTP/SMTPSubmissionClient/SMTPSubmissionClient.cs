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

using System.Text;
using System.Globalization;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.TLS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// An SMTP submission client (RFC 6409): an application hands a typed message to one configured
    /// submission server (587/465, STARTTLS or implicit TLS + SASL AUTH, SCRAM-SHA-256 preferred and
    /// never cleartext) and gets that server's verdict now. This is the app→MSA role — distinct from
    /// <see cref="SMTPOutboundClient"/>, the MTA→MTA relay engine that does MX lookup, opportunistic
    /// TLS/DANE/MTA-STS and DKIM signing for background/queued and direct-to-MX delivery.
    /// </summary>
    public class SMTPSubmissionClient : ATLSClient, ISMTPSubmissionClient
    {

        #region Data

        private static readonly Byte[]         ByteZero            = new Byte[1] { 0x00 };

        // Per-instance send lock (was a process-wide static that serialized every SMTPSubmissionClient).
        private readonly SemaphoreSlim         sendLock            = new (1, 1);

        // Per-command read/response timeout — bounds how long a server can stall us, silent or
        // sending its reply an octet at a time.
        private readonly TimeSpan              commandTimeout;

        // How long the server may take to answer the end of the message (RFC 5321 §4.5.3.2.6).
        private readonly TimeSpan              dataTerminationTimeout;

        // What was read from the server and not yet taken as a reply: the start of the next one, or,
        // with commands pipelined (RFC 2920), the next replies. Octets, so that a UTF-8 character
        // split across TCP segments is decoded whole.
        private          Byte[]                replyBuffer         = new Byte[16 * 1024];
        private          Int32                 replyBuffered;

        // A reply longer than this is not one.
        private const    Int32                 MaxReplyLength      = 1024 * 1024;

        // RFC 5321 §4.5.3.2: "a timer is set for each SMTP command and for each buffer of the data
        // transfer. The latter means that the overall timeout is inherently proportional to the size
        // of the message."
        private const    Int32                 WriteBlockSize      = 64 * 1024;

        // Whether the server sent anything behind the last reply that was read.
        private Boolean                        dataAfterLastReply  => replyBuffered > 0;

        private readonly ILogger<SMTPSubmissionClient>   smtpLogger;

        #endregion

        #region Properties

        /// <summary>
        /// The local domain is used in the HELO or EHLO commands sent to
        /// the SMTP server. If left unset, the local IP address will be
        /// used instead, as an address literal (RFC 5321 §4.1.3).
        /// </summary>
        public String?              LocalDomain             { get; }

        /// <summary>
        /// A login name which can be used for SMTP authentication.
        /// </summary>
        public String?              Login                   { get; }

        /// <summary>
        /// The password for the login name, which both will be used
        /// for SMTP authentication.
        /// </summary>
        public String?              Password                { get; }



        public UInt64               MaxMailSize             { get; }


        public SMTPAuthMethods      AuthMethods             { get; }


        public IEnumerable<String>  UnknownAuthMethods      { get; }


        public SmtpCapabilities     Capabilities;

        public DomainName           RemoteHost              { get; }

        public TLSUsage             UseTLS                  { get; }

        /// <summary>
        /// The TLS handshake, after STARTTLS or right after connecting, is one more step
        /// that a silent server can stall, and gets the same deadline as every command.
        /// Without it a server, or anyone on the path, that answered STARTTLS with 220
        /// and then ignored the ClientHello held the send for as long as the caller's
        /// token allowed - with no RequestTimeout, forever.
        /// </summary>
        protected override TimeSpan? TLSHandshakeTimeout
            => commandTimeout;

        #endregion

        #region Events


        public event OnSendEMailRequestDelegate?   OnSendEMailRequest;


        public event OnSendEMailResponseDelegate?  OnSendEMailResponse;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a new SMTP client for sending e-mails.
        /// </summary>
        /// <param name="RemoteHost"></param>
        /// <param name="RemotePort"></param>
        /// <param name="Login"></param>
        /// <param name="Password"></param>
        /// <param name="LocalDomain"></param>
        /// <param name="UseIPv4">Whether to use IPv4 as networking protocol.</param>
        /// <param name="UseIPv6">Whether to use IPv6 as networking protocol. Both are the default: a server may have an AAAA record alone.</param>
        /// <param name="PreferIPv6">Prefer IPv6 (instead of IPv4) as networking protocol.</param>
        /// <param name="UseTLS">Whether Transport Layer Security should be used or not.</param>
        /// <param name="RemoteCertificateValidator">A callback for validating the remote server certificate.</param>
        /// <param name="ConnectionTimeout">The timeout connecting to the remote service.</param>
        /// <param name="CommandTimeout">How long the server may take to answer a command - to the end of its reply -, to take a block of the message, and for a TLS handshake. Default is 5 minutes, RFC 5321 §4.5.3.2's minimum for the greeting, MAIL and RCPT.</param>
        /// <param name="DataTerminationTimeout">How long the server may take to answer the end of the message. Default is 10 minutes, RFC 5321 §4.5.3.2.6: "A spurious timeout at this point ... would typically result in delivery of multiple copies of the message".</param>
        /// <param name="DNSClient">An optional DNS client used to resolve DNS names.</param>
        /// <param name="AutoConnect">Connect to the TCP service automatically on startup. Default is false.</param>
        /// <param name="CancellationToken"></param>
        public SMTPSubmissionClient(DomainName                                                          RemoteHost,
                                    IPPort                                                              RemotePort,
                                    String?                                                             Login                        = null,
                                    String?                                                             Password                     = null,
                                    String?                                                             LocalDomain                  = null,
                                    Boolean                                                             UseIPv4                      = true,
                                    Boolean                                                             UseIPv6                      = true,
                                    Boolean                                                             PreferIPv6                   = false,
                                    TLSUsage                                                            UseTLS                       = TLSUsage.STARTTLS,
                                    RemoteTLSServerCertificateValidationHandler<SMTPSubmissionClient>?  RemoteCertificateValidator   = null,
                                    TimeSpan?                                                           ConnectionTimeout            = null,
                                    TimeSpan?                                                           CommandTimeout               = null,
                                    IDNSClient?                                                         DNSClient                    = null,
                                    Boolean                                                             AutoConnect                  = false,
                                    CancellationToken?                                                  CancellationToken            = null,
                                    ILoggerFactory?                                                     LoggerFactory                = null,
                                    TimeSpan?                                                           DataTerminationTimeout       = null)

            : base(BuildSMTPURL(RemoteHost, RemotePort, UseTLS),

                   RemoteCertificateValidator: RemoteCertificateValidator is not null
                                                   ? (sender,
                                                      certificate,
                                                      certificateChain,
                                                      tlsClient,
                                                      policyErrors) => RemoteCertificateValidator.Invoke(
                                                                           sender,
                                                                           certificate,
                                                                           certificateChain,
                                                                           (SMTPSubmissionClient) tlsClient,
                                                                           policyErrors
                                                                       )
                                                   : null,
                   EnforceTLS:                 UseTLS == TLSUsage.TLSSocket,

                   // RFC 9325 §3.1.1: "Implementations MUST support TLS 1.2" - TLS 1.3 alone, the
                   // default of Hermod's TLS clients, shuts out a submission server that has no
                   // TLS 1.3. The platform decides on the cipher suite: see SessionIsWeak.
                   TLSProtocols:               SslProtocols.Tls12 | SslProtocols.Tls13,

                   IPVersionPreference:        ToIPVersionPreference(UseIPv4, UseIPv6, PreferIPv6),
                   ConnectTimeout:             ConnectionTimeout,
                   DNSClient:                  DNSClient,
                   LoggerFactory:              LoggerFactory)

        {

            this.Login               = Login;
            this.Password            = Password;
            this.LocalDomain         = LocalDomain;
            this.UnknownAuthMethods  = [];
            this.RemoteHost          = RemoteHost;
            this.UseTLS              = UseTLS;
            // RFC 5321 §4.5.3.2: "the minimum per-command timeout values SHOULD be as follows" -
            // 5 minutes for the greeting, MAIL and RCPT, 10 for the reply to the end of data.
            this.commandTimeout          = CommandTimeout         ?? TimeSpan.FromMinutes(5);
            this.dataTerminationTimeout  = DataTerminationTimeout ?? TimeSpan.FromMinutes(10);
            this.smtpLogger          = (LoggerFactory ?? NullLoggerFactory.Instance).CreateLogger<SMTPSubmissionClient>();

            if (AutoConnect)
                ReconnectAsync(CancellationToken ?? default).GetAwaiter().GetResult();

        }

        #endregion


        #region BuildSMTPURL(RemoteHost, RemotePort, UseTLS)

        private static URL BuildSMTPURL(DomainName  RemoteHost,
                                        IPPort      RemotePort,
                                        TLSUsage    UseTLS)
            => URL.Parse(
                   String.Concat(
                       UseTLS == TLSUsage.TLSSocket
                           ? "tls://"
                           : "tcp://",
                       $"{RemoteHost.Trimmed}:{RemotePort}"
                   )
               );

        #endregion

        #region ToIPVersionPreference(UseIPv4, UseIPv6, PreferIPv6)

        private static IPVersionPreference ToIPVersionPreference(Boolean UseIPv4,
                                                                 Boolean UseIPv6,
                                                                 Boolean PreferIPv6)
        {

            if (UseIPv4 && !UseIPv6)
                return IPVersionPreference.IPv4Only;

            if (!UseIPv4 && UseIPv6)
                return IPVersionPreference.IPv6Only;

            return PreferIPv6
                       ? IPVersionPreference.PreferIPv6
                       : IPVersionPreference.PreferIPv4;

        }

        #endregion


        #region (private) GenerateMessageId(Mail, DomainPart = null)

        private Message_Id GenerateMessageId(EMail        Mail,
                                             DomainName?  DomainPart   = null)
        {

            var randomBytes  = new Byte[16];
            Random.Shared.NextBytes(randomBytes);

            var hashedBytes  = SHA256.HashData([
                                   .. randomBytes,
                                   .. (Mail.From?.ToString() ?? "").ToUTF8Bytes(),
                                   .. Mail.Subject.            ToUTF8Bytes(),
                                   .. Mail.Date.   ToISO8601().ToUTF8Bytes(),
                               ]);

            return Message_Id.Parse(
                       hashedBytes.ToHexString()[..24],
                       DomainPart is not null
                           ? DomainPart.FullName
                           : RemoteHost.FullName);

        }

        #endregion


        #region (protected) SendCommandAsync                 (Command, CancellationToken = default)

        /// <summary>
        /// Write a single SMTP command line to the server, fully asynchronously. The per-command
        /// deadline (<see cref="commandTimeout"/>) is enforced via a linked cancellation token — a
        /// silent/stalled server is surfaced as an <see cref="SMTPTimeoutException"/>, a dropped
        /// connection as an <see cref="SMTPConnectionClosedException"/>, and a caller cancellation
        /// propagates as an <see cref="OperationCanceledException"/>.
        /// </summary>
        protected Task SendCommandAsync(String             Command,
                                        CancellationToken  CancellationToken   = default)

            => SendOctetsAsync(Encoding.UTF8.GetBytes(Command + "\r\n"), Command, CancellationToken);


        /// <summary>
        /// Send several commands in one write, without waiting for replies in between - a
        /// PIPELINING group (RFC 2920 §3.1). The caller reads one reply per command, in order.
        /// </summary>
        protected Task SendCommandsAsync(IEnumerable<String>  Commands,
                                         CancellationToken    CancellationToken   = default)
        {
            var commands = Commands.ToArray();
            return SendOctetsAsync(Encoding.UTF8.GetBytes(String.Concat(commands.Select(command => command + "\r\n"))),
                                   String.Join(" | ", commands),
                                   CancellationToken);
        }


        /// <summary>
        /// Write octets as they are, each block of them within the command timeout: a message sent
        /// by BDAT may take as long as its size needs, as long as the server keeps taking it.
        /// </summary>
        /// <param name="Octets">What to send.</param>
        /// <param name="LogText">What to log for it.</param>
        /// <param name="CancellationToken">A cancellation token.</param>
        protected async Task SendOctetsAsync(Byte[]             Octets,
                                             String             LogText,
                                             CancellationToken  CancellationToken   = default)
        {

            var stream = ActiveStream ?? throw new SMTPConnectionClosedException("SMTP client is not connected.");

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);

            try
            {

                for (var offset = 0; offset < Octets.Length; offset += WriteBlockSize)
                {
                    cts.CancelAfter(commandTimeout);
                    await stream.WriteAsync(Octets.AsMemory(offset, Math.Min(WriteBlockSize, Octets.Length - offset)), cts.Token).ConfigureAwait(false);
                }

                cts.CancelAfter(commandTimeout);
                await stream.FlushAsync(cts.Token).ConfigureAwait(false);

            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested && !CancellationToken.IsCancellationRequested)
            {
                // Our per-command deadline elapsed (not a caller cancellation) → timeout.
                throw new SMTPTimeoutException();
            }
            catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException)
            {
                // The server dropped the connection while we were sending (e.g. mid-DATA) → fail fast.
                throw new SMTPConnectionClosedException($"The SMTP connection was lost while sending: {e.Message}");
            }

            smtpLogger.LogTrace("SMTP command to {RemoteSocket}: {Command}",
                                RemoteSocket,
                                LogText);

        }

        #endregion

        #region (protected) SendCommandAndWaitForResponseAsync (Command, CancellationToken = default)

        protected async Task<SMTPExtendedResponse> SendCommandAndWaitForResponseAsync(String             Command,
                                                                                      CancellationToken  CancellationToken   = default)
        {

            await SendCommandAsync(Command, CancellationToken).ConfigureAwait(false);

            return (await ReadSMTPResponsesAsync(CancellationToken).ConfigureAwait(false)).First();

        }

        #endregion

        #region (protected) SendCommandAndWaitForResponsesAsync(Command, CancellationToken = default)

        protected async Task<IEnumerable<SMTPExtendedResponse>> SendCommandAndWaitForResponsesAsync(String             Command,
                                                                                                   CancellationToken  CancellationToken   = default)
        {

            await SendCommandAsync(Command, CancellationToken).ConfigureAwait(false);

            return await ReadSMTPResponsesAsync(CancellationToken).ConfigureAwait(false);

        }

        #endregion


        #region (private)   SendCommandsAndReadResponsesAsync   (Commands, CancellationToken = default)

        /// <summary>
        /// Send a group of commands (RFC 2920 §3.1), and read one reply to each of them - while the
        /// group is still being sent. The RFC has a client that cannot do both check that the group
        /// fits into the TCP window: "Failure to perform this check can lead to deadlock
        /// conditions" - the server waits for its replies to be read before it reads on, and the
        /// client for its commands to be read.
        /// </summary>
        /// <param name="Commands">The commands.</param>
        /// <param name="CancellationToken">A cancellation token.</param>
        private async Task<List<SMTPExtendedResponse>> SendCommandsAndReadResponsesAsync(IReadOnlyList<String>  Commands,
                                                                                         CancellationToken      CancellationToken   = default)
        {

            using var cts  = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);

            var sending    = SendCommandsAsync(Commands, cts.Token);
            var responses  = new List<SMTPExtendedResponse>(Commands.Count);

            try
            {

                while (responses.Count < Commands.Count)
                    responses.Add((await ReadSMTPResponsesAsync(CancellationToken).ConfigureAwait(false)).First());

                await sending.ConfigureAwait(false);

                return responses;

            }
            catch
            {

                // Not left behind: what is still being sent ends with the session.
                await cts.CancelAsync().ConfigureAwait(false);
                try { await sending.ConfigureAwait(false); } catch { }

                throw;

            }

        }

        #endregion

        #region (private)   ReadSMTPResponsesAsync              (CancellationToken = default)

        private async Task<IEnumerable<SMTPExtendedResponse>> ReadSMTPResponsesAsync(CancellationToken  CancellationToken   = default,
                                                                                    TimeSpan?          Timeout             = null)
        {

            var stream = ActiveStream ?? throw new SMTPConnectionClosedException("SMTP client is not connected.");

            // A single SMTP reply may be multi-line (RFC 5321 §4.2.1): every line but the last has a
            // '-' after the status code, the final line a ' '. It may arrive split across several TCP
            // segments - anywhere, also inside a UTF-8 character - so octets are collected until the
            // reply is complete, and only the complete reply is decoded. What came behind it stays in
            // the buffer for the next call.
            Int32 replyEnd;

            // Bound the reply so a non-responsive server ("mean" test) is detected within the command
            // timeout instead of blocking indefinitely. Async I/O ignores the stream's
            // Read/WriteTimeout, so the deadline is a linked, self-cancelling token - one for the
            // whole reply, RFC 5321 §4.5.3.2: "a timer is set for each SMTP command". Begun again
            // with every read, it never ended for a server that sends an octet now and then.
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            cts.CancelAfter(Timeout ?? commandTimeout);

            while ((replyEnd = EndOfFirstReply(replyBuffer.AsSpan(0, replyBuffered))) < 0)
            {

                if (replyBuffered == replyBuffer.Length)
                {
                    if (replyBuffer.Length >= MaxReplyLength)
                        throw new SMTPClientException($"SMTP reply longer than {MaxReplyLength} octets");
                    Array.Resize(ref replyBuffer, replyBuffer.Length * 2);
                }

                Int32 nread;

                try
                {
                    nread = await stream.ReadAsync(replyBuffer.AsMemory(replyBuffered), cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cts.IsCancellationRequested && !CancellationToken.IsCancellationRequested)
                {
                    throw new SMTPTimeoutException();
                }
                catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException)
                {
                    // Connection reset / aborted / disposed mid-read → treat as an abrupt close.
                    throw new SMTPConnectionClosedException($"The SMTP connection was lost: {e.Message}");
                }

                // A graceful close (FIN) surfaces as a 0-byte read → fail fast, do not spin.
                if (nread <= 0)
                    throw new SMTPConnectionClosedException();

                replyBuffered += nread;

            }

            // The reply ends with its first final line, not with whatever the read happened to
            // return: on Linux a "220 Ready to start TLS" and the bytes after it regularly arrive in
            // one read, and pipelined replies (RFC 2920) arrive together by design.
            var text = Encoding.UTF8.GetString(replyBuffer, 0, replyEnd);

            replyBuffered -= replyEnd;
            Array.Copy(replyBuffer, replyEnd, replyBuffer, 0, replyBuffered);

            var responses = new List<SMTPExtendedResponse>();

            foreach (var line in text.Split("\r\n").Where(line => line.IsNotNullOrEmpty()))
            {

                var statusCodeChars  = line.TakeWhile(b => b != ' ' && b != '-').ToArray();
                var more             = statusCodeChars.Length < line.Length && line[statusCodeChars.Length] == '-';
                var description      = line.Skip(statusCodeChars.Length + 1).ToArray();

                if (UInt16.TryParse(new String(statusCodeChars), out var statusCode))
                    responses.Add(new SMTPExtendedResponse((SMTPStatusCodes) statusCode,
                                                           new String(description),
                                                           more));

            }

            // A well-formed-but-unparseable reply (e.g. garbage) must not yield an empty set that would
            // NRE the callers' .First(); surface it as a failed transaction.
            if (responses.Count == 0)
                responses.Add(new SMTPExtendedResponse(SMTPStatusCodes.TransactionFailed, "Unparseable server response"));

            return responses;

        }

        #endregion

        #region (private static) EndOfFirstReply                (Text)

        /// <summary>
        /// The index just behind the CR LF of the first final reply line in the given octets
        /// (three digits followed by a space or nothing, RFC 5321 §4.2.1), or -1 while there is none.
        /// </summary>
        internal static Int32 EndOfFirstReply(ReadOnlySpan<Byte> Octets)
        {

            var start = 0;

            while (true)
            {

                var eol = Octets[start..].IndexOf("\r\n"u8);
                if (eol < 0)
                    return -1;

                var line = Octets.Slice(start, eol);

                if (line.Length >= 3 && Char.IsAsciiDigit((Char) line[0]) && Char.IsAsciiDigit((Char) line[1]) && Char.IsAsciiDigit((Char) line[2]) &&
                    (line.Length == 3 || line[3] == (Byte) ' '))
                    return start + eol + 2;

                start += eol + 2;

            }

        }

        /// <summary>
        /// Forget whatever was read behind the last reply - on a new connection, and when the
        /// stream changes under the reader (STARTTLS).
        /// </summary>
        private void DiscardPendingReplies()
            => replyBuffered = 0;

        #endregion


        #region (private) EndSessionAsync(SayQuit, CancellationToken)

        /// <summary>
        /// End an attempt, delivered or not. RFC 5321 §4.1.1.10: "The sender MUST NOT
        /// intentionally close the transmission channel until it sends a QUIT command, and it
        /// SHOULD wait until it receives the reply" - so QUIT whenever the session still carries
        /// one, then close the connection: left open, it held a session slot on the server until
        /// the next Send or Dispose. QUIT is best effort; its reply changes nothing about the
        /// attempt's result.
        /// </summary>
        private async Task EndSessionAsync(Boolean            SayQuit,
                                           CancellationToken  CancellationToken)
        {

            if (SayQuit)
            {
                try
                {

                    var quitResponse = await SendCommandAndWaitForResponseAsync("QUIT", CancellationToken).ConfigureAwait(false);

                    if (quitResponse.StatusCode != SMTPStatusCodes.ServiceClosingTransmissionChannel)
                        smtpLogger.LogDebug("SMTP server {RemoteHost} answered QUIT with {StatusCode} {Response}",
                                            RemoteHost, (UInt16) quitResponse.StatusCode, quitResponse.Response);

                }
                catch (Exception e)
                {
                    smtpLogger.LogDebug(e, "SMTP server {RemoteHost} did not answer QUIT", RemoteHost);
                }
            }

            await CloseConnection().ConfigureAwait(false);

        }

        #endregion

        #region (internal) EhloLine(Line)

        /// <summary>
        /// An EHLO reply line with its keyword in upper case and its parameters unchanged:
        /// "starttls" is "STARTTLS", "size 1000" is "SIZE 1000", "auth plain" is "AUTH plain".
        /// RFC 5321 §2.4: "Verbs and argument values (e.g., "TO:" or "to:" in the RCPT command
        /// and extension name keywords) are not case sensitive".
        /// </summary>
        internal static String EhloLine(String Line)
        {
            var space = Line.IndexOf(' ');
            return space < 0
                       ? Line.ToUpperInvariant()
                       : Line[..space].ToUpperInvariant() + Line[space..];
        }

        #endregion

        #region (private) SendDataAsync(Lines, CancellationToken = default)  — dot-stuffed message body

        /// <summary>
        /// Send the message content on the DATA channel with RFC 5321 §4.5.2 dot-stuffing: any line
        /// beginning with '.' gets an extra leading '.', so a bare "." line cannot terminate DATA early.
        /// The terminating "." is sent separately by the caller.
        /// </summary>
        private async Task SendDataAsync(IEnumerable<String>  Lines,
                                         CancellationToken    CancellationToken   = default)
        {
            foreach (var line in Lines)
                await SendCommandAsync(line.StartsWith('.') ? "." + line : line, CancellationToken).ConfigureAwait(false);
        }

        #endregion

        #region (internal) WireLines(Lines)

        /// <summary>
        /// The lines of a message as they go on the wire. RFC 5321 §2.3.8: "In addition, the
        /// appearance of "bare" "CR" or "LF" characters in text (i.e., either without the other)
        /// has a long history of causing problems in mail implementations [...] SMTP client
        /// implementations MUST NOT transmit these characters except when they are intended as
        /// line terminators and then MUST transmit them only as a &lt;CRLF&gt; sequence."
        /// A serialized line may still hold one - a body text with "\n" in it - so each CR LF,
        /// bare CR and bare LF inside a line ends it there. Sent verbatim, "\n.\n" in a body was
        /// the end of DATA to a server that takes a bare LF for a line end, and what followed
        /// was read as commands (SMTP smuggling). Split here, a "." line is dot-stuffed like
        /// any other.
        /// </summary>
        internal static String[] WireLines(IEnumerable<String> Lines)

            => [.. Lines.SelectMany(line => line.Split([ "\r\n", "\r", "\n" ], StringSplitOptions.None))];

        #endregion

        #region (internal) MessageSize(Lines)

        /// <summary>
        /// The size of a message for SIZE= (RFC 1870 §5): the octets of its lines as sent, "including
        /// CR-LF pairs, but not the SMTP DATA command's terminating dot or doubled quoting dots" -
        /// so every line's CR LF, the last one's too.
        /// </summary>
        internal static UInt64 MessageSize(IEnumerable<String> Lines)

            => Lines.Aggregate(0UL, (size, line) => size + (UInt64) Encoding.UTF8.GetByteCount(line) + 2);

        #endregion

        #region (internal) NeedsSmtpUtf8(EMailEnvelop, MessageLines)

        /// <summary>
        /// Whether this transaction needs SMTPUTF8 (RFC 6531): an envelope address with UTF-8 in
        /// it - a local-part, or a domain in U-labels -, or a header field with UTF-8 in it (§3.7.4,
        /// RFC 6532), of the message or of one of its parts: RFC 6532 §3.7 counts "8-bit UTF-8 values
        /// in the header fields of body parts" as well, the file name of an attachment written as it
        /// is. Not the content: 8-bit content in the body is BODY=8BITMIME's (RFC 6152), and
        /// "if the SMTPUTF8-aware SMTP client is aware that neither the envelope nor the message
        /// being sent requires any of the SMTPUTF8 extension capabilities, it SHOULD NOT supply the
        /// SMTPUTF8 parameter" (§3.4).
        /// </summary>
        /// <param name="EMailEnvelop">The envelope.</param>
        /// <param name="MessageLines">The lines of the message as sent.</param>
        internal static Boolean NeedsSmtpUtf8(EMailEnvelop EMailEnvelop, IEnumerable<String> MessageLines)
        {

            static Boolean NonAscii(String s) => s.Any(c => c > '\x7F');

            if (EMailEnvelop.MailFrom.Any(a => NonAscii(a.Address.ToString())) ||
                EMailEnvelop.RcptTo.  Any(a => NonAscii(a.Address.ToString())))
                return true;

            var lines = MessageLines as IReadOnlyCollection<String> ?? [.. MessageLines];

            if (!lines.Any(NonAscii))
                return false;

            // The header section ends with the first empty line (RFC 5322 §2.1).
            return lines.TakeWhile(line => line.Length > 0).Any(NonAscii) ||
                   MimeMessage.HasUtf8InPartHeaders(Encoding.UTF8.GetBytes(String.Join("\r\n", lines)));

        }

        #endregion

        #region (private) SessionIsWeak

        /// <summary>
        /// Whether the TLS session has a cipher suite RFC 9325 advises against: with TLS 1.2, SChannel
        /// agrees to one with RSA key transport when the server has nothing better, and who gets the
        /// key of that server one day reads the password in every session recorded before.
        /// </summary>
        private Boolean SessionIsWeak
            => tlsStream is { IsAuthenticated: true } stream &&
               TLSCipherSuites.IsWeak(stream.NegotiatedCipherSuite);

        #endregion

        #region (private) AuthenticateAsync(Login, Password, Offered, CancellationToken = default)

        /// <summary>
        /// How an AUTH command ended.
        /// </summary>
        /// <param name="Succeeded">Whether the client is signed in.</param>
        /// <param name="Reply">What the server said to it; null where the client ended it - a challenge that is none, a server that does not know the password.</param>
        private sealed record AuthResult(Boolean                Succeeded,
                                         SMTPExtendedResponse?  Reply)
        {

            /// <summary>
            /// Ended by the client itself.
            /// </summary>
            public static AuthResult Cancelled { get; } = new (false, null);

            /// <summary>
            /// As the server answered the last line of the exchange.
            /// </summary>
            public static AuthResult Of(SMTPExtendedResponse Reply)
                => new (Reply.StatusCode.IsPositiveCompletion(), Reply);

            /// <summary>
            /// Whether the server refused the mechanism, and not the password. RFC 4954 §6, 534: "the
            /// selected authentication mechanism is weaker than server policy permits for that user.
            /// The client SHOULD retry with a new authentication mechanism"; 432: "the user needs to
            /// transition to the selected authentication mechanism. This is typically done by
            /// authenticating once using the [PLAIN] authentication mechanism"; §4: a 504 to a
            /// mechanism the server does not support.
            /// </summary>
            public Boolean AnotherMechanismMayDo
                => !Succeeded && Reply is not null && (UInt16) Reply.StatusCode is 432 or 504 or 534;

        }

        /// <summary>
        /// Sign in with the strongest mechanism both sides have, and with the next one where the
        /// server refuses the mechanism. Never after a wrong password: the next one would be told
        /// the same, and a server that locks accounts counts the attempts.
        /// </summary>
        private async Task<AuthResult> AuthenticateAsync(String             Login,
                                                         String             Password,
                                                         SMTPAuthMethods    Offered,
                                                         CancellationToken  CancellationToken   = default)
        {

            // RFC 4954 §4: "both client and server SHOULD (*) use the [SASLprep] profile of the
            // [StringPrep] algorithm to prepare these names for transmission or comparison"; RFC
            // 5802 §5.1 says the same of SCRAM. A name that SASLprep prohibits goes as it is.
            var name    = SaslPrep.Normalize(Login);

            AuthResult? result = null;

            foreach (var (method, authenticate) in new (SMTPAuthMethods, Func<String, String, CancellationToken, Task<AuthResult>>)[] {
                                                       (SMTPAuthMethods.SCRAM_SHA_256, ScramSha256AuthenticateAsync),
                                                       (SMTPAuthMethods.PLAIN,         AuthPlainAsync),
                                                       (SMTPAuthMethods.LOGIN,         AuthLoginAsync),
                                                       (SMTPAuthMethods.CRAM_MD5,      AuthCramMd5Async)
                                                   })
            {

                if (!Offered.HasFlag(method))
                    continue;

                result = await authenticate(name, Password, CancellationToken).ConfigureAwait(false);

                if (!result.AnotherMechanismMayDo)
                    break;

                smtpLogger.LogInformation("SMTP server {RemoteHost} refused the mechanism {Method}: {StatusCode} {Response}",
                                          RemoteHost, method, (UInt16) result.Reply!.StatusCode, result.Reply.Response);

            }

            return result
                       ?? throw new SMTPClientException("The SMTP server offers no supported authentication mechanism.");

        }

        #endregion

        #region (private) ScramSha256AuthenticateAsync(Login, Password, CancellationToken = default)

        /// <summary>
        /// Perform a client-side SCRAM-SHA-256 (RFC 7677 / RFC 5802) authentication exchange.
        /// Succeeded when the server proved it knows the password - its server-final-message carries
        /// the ServerSignature - and then said 235.
        /// </summary>
        private async Task<AuthResult> ScramSha256AuthenticateAsync(String             Login,
                                                                 String             Password,
                                                                 CancellationToken  CancellationToken   = default)
        {

            static String B64(Byte[] b) => Convert.ToBase64String(b);

            // client-first
            var clientNonce      = B64(RandomNumberGenerator.GetBytes(18));
            var clientFirstBare  = $"n={EscapeSaslName(Login)},r={clientNonce}";
            var gs2Header        = "n,,";

            var first = await SendCommandAndWaitForResponseAsync("AUTH SCRAM-SHA-256 " + B64((gs2Header + clientFirstBare).ToUTF8Bytes()), CancellationToken).ConfigureAwait(false);
            if (!first.StatusCode.IsPositiveIntermediate())
                return new AuthResult(false, first);

            // server-first: r=<nonce>,s=<salt>,i=<iterations>. RFC 4954 §4: "If the client cannot
            // BASE64 decode any of the server's challenges, it MUST cancel the authentication
            // using the "*" response" - and what is not of the alphabet is no base64 (no white
            // space skipped).
            var serverFirst  = DecodeBase64(first.Response);
            if (serverFirst is null)
            {
                await SendCommandAndWaitForResponseAsync("*", CancellationToken).ConfigureAwait(false);
                return AuthResult.Cancelled;
            }

            // The first of a name counts: r, s and i come before the extensions, of which there may
            // be any number, and "Unknown optional extensions MUST be ignored upon receipt" (RFC
            // 5802 §5.1) - however often one of them comes.
            var attrs        = serverFirst.Split(',').
                                   Where   (p => p.Length > 1 && p[1] == '=').
                                   GroupBy (p => p[0]).
                                   ToDictionary(p => p.Key, p => p.First()[2..]);

            // RFC 5802 §5.1: "m: This attribute is reserved for future extensibility. In this
            // version of SCRAM, its presence in a client or a server message MUST cause
            // authentication failure when the attribute is parsed by the other end" - the
            // mandatory extension of §7's reserved-mext, which this client does not know. Unknown
            // optional extensions after i= "MUST be ignored upon receipt", and are. A
            // server-first-message the client does not answer with a proof is answered with "*"
            // (RFC 4954 §4), so that the server is not left waiting for its response.
            // §7: salt = "s=" base64, iteration-count = "i=" posit-number - a salt that is no
            // base64, or a count with a sign, white space, a leading zero or no value above 0, is
            // no server-first-message either. Nor is a count nobody can wait for answered (§9).
            if ( attrs.ContainsKey('m')                                                          ||
                !attrs.TryGetValue('r', out var serverNonce) || !serverNonce.StartsWith(clientNonce, StringComparison.Ordinal) ||
                !attrs.TryGetValue('s', out var saltB64)     || DecodeSalt(saltB64)       is not { } salt ||
                !attrs.TryGetValue('i', out var iterStr)     || PositNumber(iterStr)      is not { } iterations ||
                 iterations > ScramSha256Client.MaxIterations)
            {
                await SendCommandAndWaitForResponseAsync("*", CancellationToken).ConfigureAwait(false);
                return AuthResult.Cancelled;
            }

            // The computation itself cannot be stopped, but nobody has to wait for it.
            var saltedPassword          = await Task.Run(() => ScramSha256Client.SaltedPassword(Password, salt, iterations), CancellationToken).
                                                     WaitAsync(CancellationToken).ConfigureAwait(false);

            var channelBinding          = B64(gs2Header.ToUTF8Bytes());   // "biws"
            var clientFinalNoProof      = $"c={channelBinding},r={serverNonce}";
            var authMessage             = $"{clientFirstBare},{serverFirst},{clientFinalNoProof}";

            var clientProof             = ScramSha256Client.ClientProof(saltedPassword, authMessage);

            var final = await SendCommandAndWaitForResponseAsync(B64($"{clientFinalNoProof},p={B64(clientProof)}".ToUTF8Bytes()), CancellationToken).ConfigureAwait(false);

            // RFC 5802 §5: "the client authenticates the server by computing the ServerSignature
            // and comparing it to the value sent by the server. If the two are different, the
            // client MUST consider the authentication exchange to be unsuccessful". The
            // server-final-message is a challenge, answered with an empty line (RFC 4422 §3,
            // RFC 4954 §4: SMTP has no additional data with a successful outcome). A 235 without
            // it is a server that never proved it knows the password. Hermod servers before this
            // put it into the 235 text, base64 - taken there too.
            var serverFinal       = "v=" + B64(ScramSha256Client.ServerSignature(saltedPassword, authMessage));

            if (final.StatusCode.IsPositiveIntermediate())
            {

                if (DecodeBase64(final.Response)?.Split(',')[0] != serverFinal)
                {
                    // Not the server's signature: the exchange is cancelled (RFC 4954 §4).
                    await SendCommandAndWaitForResponseAsync("*", CancellationToken).ConfigureAwait(false);
                    return AuthResult.Cancelled;
                }

                return AuthResult.Of(await SendCommandAndWaitForResponseAsync("", CancellationToken).ConfigureAwait(false));

            }

            if (final.StatusCode.IsPositiveCompletion() &&
                !final.Response.Split(' ', StringSplitOptions.RemoveEmptyEntries).
                                Any(word => DecodeBase64(word)?.Split(',')[0] == serverFinal))
                return AuthResult.Cancelled;

            return AuthResult.Of(final);

        }

        // A saslname (RFC 5802 §5.1, n): "The characters ',' or '=' in usernames are sent as
        // '=2C' and '=3D' respectively".
        private static String EscapeSaslName(String value)
            => value.Replace("=", "=3D").Replace(",", "=2C");

        // The UTF-8 text of a base64 value, or null when it is none - as RFC 4954 §4 has it,
        // the alphabet and nothing else.
        private static String? DecodeBase64(String value)
            => SaslBase64.Decode(value)?.ToUTF8String();

        // The salt of a server-first-message (RFC 5802 §7: salt = "s=" base64), or null when it
        // is no base64.
        private static Byte[]? DecodeSalt(String value)
            => SaslBase64.Decode(value);

        // RFC 5802 §7: posit-number = %x31-39 *DIGIT, "A positive number" - no sign, no white
        // space, no leading zero; null when it is none, or more than an Int32 holds.
        private static Int32? PositNumber(String value)
            => value.Length > 0 && value[0] is >= '1' and <= '9' && value.All(Char.IsAsciiDigit) &&
               Int32.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var number)
                   ? number
                   : null;

        #endregion

        #region (private) AuthPlainAsync / AuthLoginAsync / AuthCramMd5Async

        private async Task<AuthResult> AuthPlainAsync(String Login, String Password, CancellationToken CancellationToken = default)
        {

            var response = Convert.ToBase64String([.. ByteZero, .. Login.ToUTF8Bytes(), .. ByteZero, .. Password.ToUTF8Bytes()]);

            // RFC 4954 §4: "If use of the initial response argument would cause the AUTH command
            // to exceed this length, the client MUST NOT use the initial response parameter (and
            // instead proceed as defined in Section 5.1 of [SASL])" - 512 octets with CR LF (RFC
            // 5321 §4.5.3.1.4): the response then follows the empty challenge.
            if (Encoding.UTF8.GetByteCount("AUTH PLAIN " + response) + 2 <= 512)
                return AuthResult.Of(await SendCommandAndWaitForResponseAsync("AUTH PLAIN " + response, CancellationToken).ConfigureAwait(false));

            var challenge = await SendCommandAndWaitForResponseAsync("AUTH PLAIN", CancellationToken).ConfigureAwait(false);
            if (!challenge.StatusCode.IsPositiveIntermediate())
                return new AuthResult(false, challenge);

            return AuthResult.Of(await SendCommandAndWaitForResponseAsync(response, CancellationToken).ConfigureAwait(false));

        }

        private async Task<AuthResult> AuthLoginAsync(String Login, String Password, CancellationToken CancellationToken = default)
        {

            var challenge = await SendCommandAndWaitForResponseAsync("AUTH LOGIN", CancellationToken).ConfigureAwait(false);
            if (!challenge.StatusCode.IsPositiveIntermediate())
                return new AuthResult(false, challenge);

            challenge     = await SendCommandAndWaitForResponseAsync(Convert.ToBase64String(Login.ToUTF8Bytes()), CancellationToken).ConfigureAwait(false);
            if (!challenge.StatusCode.IsPositiveIntermediate())
                return new AuthResult(false, challenge);

            return AuthResult.Of(await SendCommandAndWaitForResponseAsync(Convert.ToBase64String(Password.ToUTF8Bytes()), CancellationToken).ConfigureAwait(false));

        }

        private async Task<AuthResult> AuthCramMd5Async(String Login, String Password, CancellationToken CancellationToken = default)
        {

            var challenge = await SendCommandAndWaitForResponseAsync("AUTH CRAM-MD5", CancellationToken).ConfigureAwait(false);
            if (!challenge.StatusCode.IsPositiveIntermediate())
                return new AuthResult(false, challenge);

            // RFC 4954 §4: a challenge that is no base64 is cancelled with "*".
            var decoded = DecodeBase64(challenge.Response);
            if (decoded is null)
            {
                await SendCommandAndWaitForResponseAsync("*", CancellationToken).ConfigureAwait(false);
                return AuthResult.Cancelled;
            }

            var response = await SendCommandAndWaitForResponseAsync(
                               Convert.ToBase64String(
                                   ISMTPSubmissionClientExtensions.CRAM_MD5(decoded,
                                                                  Login,
                                                                  Password)),
                               CancellationToken).ConfigureAwait(false);

            return AuthResult.Of(response);

        }

        #endregion


        #region (private) EhloArgument / (internal) AddressLiteral(Address)

        /// <summary>
        /// What EHLO and HELO name this client by. RFC 5321 §4.1.4: "The domain name given in the
        /// EHLO command MUST be either a primary host name (a domain name that resolves to an
        /// address RR) or, if the host has no name, an address literal". The configured local
        /// domain, else the address this connection leaves from - the bare machine name the
        /// client used to send ("octal", "runner-7f3a") is neither. RFC 6531 §3.7.1: "the
        /// SMTPUTF8-aware SMTP client MUST send only ASCII (LDH label or A-label [RFC5890]) domains
        /// in the EHLO command" - a local domain in U-labels is said in its A-labels.
        /// </summary>
        private String EhloArgument

            => LocalDomain is not null
                   ? Idna.ToAscii(LocalDomain)
                   : CurrentLocalEndPoint is { } localEndPoint
                         ? AddressLiteral(localEndPoint.Address)
                         : System.Net.Dns.GetHostName();

        /// <summary>
        /// The RFC 5321 §4.1.3 address literal of an address: "[192.0.2.1]", "[IPv6:2001:db8::1]".
        /// An IPv4 address mapped into IPv6 (a dual-mode socket) is the IPv4 address; a zone index
        /// ("%3") is local to this host and not part of the grammar.
        /// </summary>
        internal static String AddressLiteral(System.Net.IPAddress Address)
        {

            if (Address.IsIPv4MappedToIPv6)
                Address = Address.MapToIPv4();

            return Address.AddressFamily == AddressFamily.InterNetwork
                       ? $"[{Address}]"
                       : $"[IPv6:{new System.Net.IPAddress(Address.GetAddressBytes())}]";

        }

        #endregion

        #region (private) IsTransientFailure(Status)

        /// <summary>
        /// Whether a send outcome is a transient TRANSPORT failure that is safe to retry (the message
        /// was certainly not accepted): a dropped/stalled connection or a failed connect. Protocol
        /// rejections, auth failures and an oversized message are terminal.
        /// </summary>
        private static Boolean IsTransientFailure(MailSentStatus Status)

            => Status is MailSentStatus.ConnectionClosed
                      or MailSentStatus.Timeout
                      or MailSentStatus.NoIPAddressFound
                      or MailSentStatus.UnknownError;

        #endregion

        #region Send(EMail,        NumberOfRetries = 3, EventTrackingId = null, RequestTimeout = null)

        /// <summary>
        /// Send the given e-mail.
        /// </summary>
        /// <param name="EMail">An e-mail.</param>
        /// <param name="NumberOfRetries">The number of retries to send the given e-mail.</param>
        /// <param name="RequestTimeout">The request timeout for sending the given e-mail.</param>
        public Task<MailSentStatus> Send(EMail              EMail,
                                         Byte               NumberOfRetries     = 3,
                                         EventTracking_Id?  EventTrackingId     = null,
                                         TimeSpan?          RequestTimeout      = null,
                                         CancellationToken  CancellationToken   = default)

            => Send(
                   new EMailEnvelop(EMail),
                   NumberOfRetries,
                   EventTrackingId,
                   RequestTimeout,
                   CancellationToken
               );

        #endregion

        #region Send          (EMailEnvelop, NumberOfRetries = 3, EventTrackingId = null, RequestTimeout = null)

        /// <summary>
        /// Send the given e-mail envelop.
        /// </summary>
        /// <param name="EMailEnvelop">An e-mail envelop.</param>
        /// <param name="NumberOfRetries">The number of retries to send the given e-mail.</param>
        /// <param name="RequestTimeout">The request timeout for sending the given e-mail.</param>
        public async Task<MailSentStatus> Send(EMailEnvelop       EMailEnvelop,
                                               Byte               NumberOfRetries     = 3,
                                               EventTracking_Id?  EventTrackingId     = null,
                                               TimeSpan?          RequestTimeout      = null,
                                               CancellationToken  CancellationToken   = default)

            => (await SendWithResult(
                          EMailEnvelop,
                          NumberOfRetries,
                          EventTrackingId,
                          RequestTimeout,
                          CancellationToken
                      )).Status;

        #endregion

        #region SendWithResult(EMail,        NumberOfRetries = 3, EventTrackingId = null, RequestTimeout = null)

        /// <summary>
        /// Send the given e-mail and return the detailed transaction result.
        /// </summary>
        /// <param name="EMail">An e-mail.</param>
        /// <param name="NumberOfRetries">The number of retries to send the given e-mail.</param>
        /// <param name="RequestTimeout">The request timeout for sending the given e-mail.</param>
        public Task<SMTPSendResult> SendWithResult(EMail              EMail,
                                                   Byte               NumberOfRetries     = 3,
                                                   EventTracking_Id?  EventTrackingId     = null,
                                                   TimeSpan?          RequestTimeout      = null,
                                                   CancellationToken  CancellationToken   = default)

            => SendWithResult(
                   new EMailEnvelop(EMail),
                   NumberOfRetries,
                   EventTrackingId,
                   RequestTimeout,
                   CancellationToken
               );

        #endregion

        #region SendWithResult(EMailEnvelop, NumberOfRetries = 3, EventTrackingId = null, RequestTimeout = null)

        /// <summary>
        /// Send the given e-mail envelop and return the detailed transaction result: the final server
        /// reply (status code, text, enhanced status code), the per-recipient results, and the number of
        /// attempts, TLS/authentication state and runtime.
        /// </summary>
        /// <param name="EMailEnvelop">An e-mail envelop.</param>
        /// <param name="NumberOfRetries">The number of retries to send the given e-mail.</param>
        /// <param name="RequestTimeout">The request timeout for sending the given e-mail.</param>
        public async Task<SMTPSendResult> SendWithResult(EMailEnvelop       EMailEnvelop,
                                                         Byte               NumberOfRetries     = 3,
                                                         EventTracking_Id?  EventTrackingId     = null,
                                                         TimeSpan?          RequestTimeout      = null,
                                                         CancellationToken  CancellationToken   = default)
        {

            var eventTrackingId = EventTrackingId ?? EventTracking_Id.New;

            #region Send OnSendEMailRequest event

            var startTime = Timestamp.Now;

            await OnSendEMailRequest.InvokeAllAsync(
                      handler => handler(
                                     startTime,
                                     this,
                                     eventTrackingId,
                                     EMailEnvelop,
                                     RequestTimeout
                                 ),
                      smtpLogger
                  );

            #endregion


            var result             = MailSentStatus.failed;
            var recipientResults   = new List<SMTPRecipientResult>();
            SMTPExtendedResponse?  finalResponse   = null;   // the end-of-DATA ack on success, or the failing reply
            var tlsActive          = false;
            var authenticated      = false;
            Byte attemptsMade      = 1;

            // The token that drives the actual I/O: the caller's token, plus a RequestTimeout deadline
            // when one was given. Now that the transport is fully async, cancelling the caller's token
            // (or the deadline elapsing) aborts an in-flight read/write instead of being ignored.
            using var requestTimeoutCancellationTokenSource = RequestTimeout.HasValue
                                                                  ? new CancellationTokenSource(RequestTimeout.Value)
                                                                  : null;
            using var linkedCancellationTokenSource         = requestTimeoutCancellationTokenSource is not null
                                                                  ? CancellationTokenSource.CreateLinkedTokenSource(CancellationToken, requestTimeoutCancellationTokenSource.Token)
                                                                  : null;
            var cancellationToken = linkedCancellationTokenSource?.Token ?? CancellationToken;

            if (await sendLock.WaitAsync(
                          RequestTimeout ?? TimeSpan.FromSeconds(60),
                          CancellationToken))
            {
                try
                {
                  for (var attempt = 0; ; attempt++)
                  {
                    // Reset per-attempt observations so a retry reports only its own transaction.
                    attemptsMade = (Byte) (attempt + 1);
                    recipientResults.Clear();
                    finalResponse = null;
                    tlsActive     = false;
                    authenticated = false;

                    // Whether the session can still be ended with QUIT: from the greeting on, until
                    // the connection is lost or its stream can no longer be trusted.
                    var sessionOpen = false;

                    try
                    {

                    var connectionResult = await ReconnectAsync(cancellationToken).ConfigureAwait(false);
                    DiscardPendingReplies();

                    if (connectionResult.IsFailure)
                    {
                        smtpLogger.LogWarning("SMTP connection to {RemoteHost}:{RemotePort} failed: {Errors}",
                                              RemoteHost,
                                              RemotePort,
                                              connectionResult.Errors.AggregateWith(", "));

                        result = connectionResult.Errors.Any(error => error.ToString().Contains("No valid remote IP address", StringComparison.OrdinalIgnoreCase))
                                     ? MailSentStatus.NoIPAddressFound
                                     : MailSentStatus.UnknownError;
                    }

                    // Implicit TLS: nothing has been said yet.
                    else if (SessionIsWeak)
                    {
                        smtpLogger.LogWarning("TLS with {RemoteHost} has the weak cipher suite {CipherSuite}; not sending",
                                              RemoteHost, tlsStream!.NegotiatedCipherSuite);
                        result = MailSentStatus.TLSUnavailable;
                    }

                    else
                    {

                            var authMethods         = SMTPAuthMethods.None;
                            var unknownAuthMethods  = new HashSet<String>();
                            var serverMaxSize       = 0UL;   // RFC 1870 SIZE limit (0 = unknown/none)
                            var supportsMtPriority  = false; // RFC 6710
                            var supportsRequireTls  = false; // RFC 8689

                            // 220 mail.ahzf.de ESMTP Postfix (Debian/GNU)
                            var LoginResponse       = await ReadSMTPResponsesAsync(cancellationToken).ConfigureAwait(false);
                            sessionOpen             = true;

                            // RFC 5321 §4.2.1: "a sender-SMTP MUST be prepared to handle codes not
                            // specified in this document and MUST do so by interpreting the first
                            // digit only" - here and for every reply below.
                            switch (LoginResponse.First().StatusCode)
                            {

                                case var greetingCode when greetingCode.IsPositiveCompletion():

                                    #region Send EHLO

                                    // EHLO - and HELO, when the server does not know EHLO -, and its reply
                                    // checked: after the greeting, and again inside TLS.
                                    async Task<IEnumerable<SMTPExtendedResponse>> GreetAsync()
                                    {

                                        var responses = await SendCommandAndWaitForResponsesAsync("EHLO " + EhloArgument, cancellationToken).ConfigureAwait(false);

                                        // 250-mail.ahzf.de
                                        // 250-PIPELINING
                                        // 250-SIZE 30720000
                                        // 250-VRFY
                                        // 250-ETRN
                                        // 250-STARTTLS
                                        // 250-AUTH LOGIN DIGEST-MD5 PLAIN CRAM-MD5
                                        // 250-AUTH=LOGIN DIGEST-MD5 PLAIN CRAM-MD5
                                        // 250-ENHANCEDSTATUSCODES
                                        // 250-8BITMIME
                                        // 250 DSN

                                        // RFC 5321 §3.2: a server that does not support EHLO answers 500, 501, 502,
                                        // 504 or 550, and "the SMTP client ... should then fall back to HELO".
                                        // HELO negotiates no extension, so its reply stands in for the EHLO list:
                                        // the greeting line alone. Before TLS, with TLSUsage.STARTTLS, that ends the
                                        // attempt as TLSUnavailable below, because no STARTTLS was offered.
                                        if ((UInt16) responses.First().StatusCode is 500 or 501 or 502 or 504 or 550)
                                        {

                                            smtpLogger.LogInformation("SMTP server {RemoteHost} refused EHLO ({StatusCode}); falling back to HELO",
                                                                      RemoteHost, (UInt16) responses.First().StatusCode);

                                            var HELOResponse = await SendCommandAndWaitForResponseAsync("HELO " + EhloArgument, cancellationToken).ConfigureAwait(false);

                                            if (!HELOResponse.StatusCode.IsPositiveCompletion())
                                                throw new SMTPClientException("SMTP HELO command error: " + HELOResponse.ToString(), HELOResponse);

                                            responses = [ HELOResponse ];

                                        }

                                        else if (responses.Any(v => !v.StatusCode.IsPositiveCompletion()))
                                        {

                                            var error = responses.Where(smtpExtendedResponse => !smtpExtendedResponse.StatusCode.IsPositiveCompletion()).
                                                                  FirstOrDefault();

                                            if (error != null)
                                                throw new SMTPClientException("SMTP EHLO command error: " + error.ToString(), error);

                                        }

                                        return responses;

                                    }

                                    var EHLOResponses = await GreetAsync().ConfigureAwait(false);

                                    #endregion

                                    #region Check for STARTTLS

                                    // TLSUsage.STARTTLS means the message goes over TLS or not at all.
                                    // Whatever stands between here and an established TLS session - no
                                    // STARTTLS offered, STARTTLS refused (454), a failed handshake or one
                                    // that is not done within the command timeout - ends the attempt. Continuing in cleartext is exactly the downgrade an
                                    // on-path attacker gets by rewriting one reply (RFC 3207 §6).
                                    if (UseTLS == TLSUsage.STARTTLS)
                                    {

                                        if (!EHLOResponses.Skip(1).Any(response => EhloLine(response.Response) == "STARTTLS"))
                                        {
                                            smtpLogger.LogWarning("SMTP server {RemoteHost} does not offer STARTTLS; not sending in cleartext", RemoteHost);
                                            result = MailSentStatus.TLSUnavailable;
                                            break;
                                        }

                                        var StartTLSResponse = await SendCommandAndWaitForResponseAsync("STARTTLS", cancellationToken).ConfigureAwait(false);

                                        if (!StartTLSResponse.StatusCode.IsPositiveCompletion())
                                        {
                                            smtpLogger.LogWarning("SMTP server {RemoteHost} refused STARTTLS ({StatusCode} {Response}); not sending in cleartext",
                                                                  RemoteHost, (UInt16) StartTLSResponse.StatusCode, StartTLSResponse.Response);
                                            result        = MailSentStatus.TLSUnavailable;
                                            finalResponse = StartTLSResponse;
                                            break;
                                        }

                                        // A TLS server does not speak before the ClientHello, so whatever came
                                        // behind the 220 was written in cleartext - by the server or by someone
                                        // on the path - into the place where the handshake belongs.
                                        if (dataAfterLastReply)
                                        {
                                            sessionOpen = false;     // the stream is not the server's alone
                                            smtpLogger.LogWarning("SMTP server {RemoteHost} sent data behind its STARTTLS reply, before the TLS handshake; not sending in cleartext",
                                                                  RemoteHost);
                                            result = MailSentStatus.TLSUnavailable;
                                            break;
                                        }

                                        DiscardPendingReplies();
                                        var startTLSResult = await StartTLS(cancellationToken).ConfigureAwait(false);

                                        if (startTLSResult.IsFailure || !IsTLSActive)
                                        {
                                            sessionOpen = false;     // half a handshake: neither TLS nor cleartext
                                            smtpLogger.LogWarning("STARTTLS handshake with {RemoteHost} failed: {Errors}; not sending in cleartext",
                                                                  RemoteHost, startTLSResult.Errors.AggregateWith(", "));
                                            result = MailSentStatus.TLSUnavailable;
                                            break;
                                        }

                                        if (SessionIsWeak)
                                        {
                                            smtpLogger.LogWarning("TLS with {RemoteHost} has the weak cipher suite {CipherSuite}; not sending",
                                                                  RemoteHost, tlsStream!.NegotiatedCipherSuite);
                                            result = MailSentStatus.TLSUnavailable;
                                            break;
                                        }

                                        // RFC 3207 §4.2: everything learnt before TLS is discarded - EHLO again
                                        // for the extensions offered inside it. "Upon completion of the TLS
                                        // handshake, the SMTP protocol is reset to the initial state", and "a
                                        // client MUST issue HELO or EHLO before starting a mail transaction"
                                        // (RFC 5321 §4.1.1.1): a refused EHLO is none - HELO for a server that
                                        // does not know EHLO, and for any other refusal no mail transaction.
                                        EHLOResponses = await GreetAsync().ConfigureAwait(false);

                                    }

                                    #endregion

                                    #region Analyze EHLO responses and set SMTP capabilities

                                    // 250-mail.ahzf.de
                                    // 250-PIPELINING
                                    // 250-SIZE 30720000
                                    // 250-VRFY
                                    // 250-ETRN
                                    // 250-STARTTLS
                                    // 250-AUTH LOGIN DIGEST-MD5 PLAIN CRAM-MD5
                                    // 250-AUTH=LOGIN DIGEST-MD5 PLAIN CRAM-MD5
                                    // 250-ENHANCEDSTATUSCODES
                                    // 250-8BITMIME
                                    // 250 DSN

                                    var mailServerName = EHLOResponses.FirstOrDefault();

                                    // The extensions of this connection, not the union of every connection this
                                    // client ever made: after a HELO fallback none were negotiated, and a flag
                                    // left over from an earlier server would put an ESMTP parameter on MAIL.
                                    Capabilities = SmtpCapabilities.None;

                                    // Keywords are not case sensitive (RFC 5321 §2.4): each line is compared
                                    // with its keyword in upper case, its parameters as the server sent them.
                                    EHLOResponses.Skip(1).Select(response => EhloLine(response.Response)).ForEach(ehloLine =>
                                    {

                                        #region PIPELINING

                                        if (ehloLine == "PIPELINING")
                                            Capabilities |= SmtpCapabilities.Pipelining;

                                        #endregion

                                        #region SIZE

                                        else if (ehloLine.StartsWith("SIZE", StringComparison.Ordinal))
                                        {

                                            Capabilities |= SmtpCapabilities.Size;

                                            // "SIZE 10485760" — the value is optional (RFC 1870 §6.1); 0 means "no fixed limit".
                                            var sizeArg = ehloLine.Length > 5 ? ehloLine[5..].Trim() : "";
                                            if (sizeArg.Length > 0 && UInt64.TryParse(sizeArg, out var maxMailSize))
                                                serverMaxSize = maxMailSize;

                                        }

                                        #endregion

                                        #region MT-PRIORITY (RFC 6710) / REQUIRETLS (RFC 8689)

                                        if (ehloLine == "MT-PRIORITY" || ehloLine.StartsWith("MT-PRIORITY ", StringComparison.Ordinal))
                                            supportsMtPriority = true;

                                        if (ehloLine == "REQUIRETLS")
                                            supportsRequireTls = true;

                                        #endregion

                                        //   else if (v.Response == "VRFY")
                                        //       Capabilities |= SmtpCapabilities.;

                                        //   else if (v.Response == "ETRN")
                                        //       Capabilities |= SmtpCapabilities.;

                                        #region STARTTLS

                                        if (ehloLine == "STARTTLS")
                                            Capabilities |= SmtpCapabilities.StartTLS;

                                        #endregion

                                        #region AUTH

                                        else if (ehloLine.StartsWith("AUTH ", StringComparison.Ordinal))
                                        {

                                            Capabilities |= SmtpCapabilities.Authentication;

                                            var authType          = ehloLine.Substring(4, 1);
                                            var foundAuthMethods  = ehloLine[5..].
                                                                        Split ([' '], StringSplitOptions.RemoveEmptyEntries).
                                                                        Select(method => method.Trim());

                                            // GMail: "AUTH LOGIN PLAIN XOAUTH XOAUTH2 PLAIN-CLIENTTOKEN"
                                            foreach (var authMethod in foundAuthMethods)
                                            {
                                                if (Enum.TryParse(authMethod.Replace('-', '_'), true, out SMTPAuthMethods parsedAuthMethod))
                                                {
                                                    if (authType == " ")
                                                        authMethods |= parsedAuthMethod;
                                                }
                                                else
                                                    unknownAuthMethods.Add(authMethod.Trim());
                                            }

                                        }

                                        #endregion

                                        #region ENHANCEDSTATUSCODES

                                        if (ehloLine == "ENHANCEDSTATUSCODES")
                                            Capabilities |= SmtpCapabilities.EnhancedStatusCodes;

                                        #endregion

                                        #region 8BITMIME

                                        if (ehloLine == "8BITMIME")
                                            Capabilities |= SmtpCapabilities.EightBitMime;

                                        #endregion

                                        #region DSN

                                        if (ehloLine == "DSN")
                                            Capabilities |= SmtpCapabilities.Dsn;

                                        #endregion

                                        #region BINARYMIME

                                        if (ehloLine == "BINARYMIME")
                                            Capabilities |= SmtpCapabilities.BinaryMime;

                                        #endregion

                                        #region CHUNKING

                                        if (ehloLine == "CHUNKING")
                                            Capabilities |= SmtpCapabilities.Chunking;

                                        #endregion

                                        #region SMTPUTF8

                                        // RFC 6531 §3.1, 3: "The SMTPUTF8-aware SMTP client MUST ignore any
                                        // parameters if they appear for this keyword" - them, not the keyword.
                                        if (ehloLine == "SMTPUTF8" || ehloLine.StartsWith("SMTPUTF8 ", StringComparison.Ordinal))
                                            Capabilities |= SmtpCapabilities.UTF8;

                                        #endregion

                                    });

                                    #endregion

                                    #region AUTH (if credentials configured)

                                    if (Login is not null)
                                    {

                                        // RFC 8314: never send credentials over an unencrypted connection.
                                        if (!IsTLSActive)
                                        {
                                            smtpLogger.LogWarning("SMTP AUTH refused: connection to {RemoteHost} is not TLS-secured", RemoteHost);
                                            result = MailSentStatus.InvalidLogin;
                                            break;
                                        }

                                        var auth = await AuthenticateAsync(Login, Password ?? "", authMethods, cancellationToken).ConfigureAwait(false);

                                        if (!auth.Succeeded)
                                        {

                                            smtpLogger.LogWarning("SMTP authentication at {RemoteHost} failed: {Reply}", RemoteHost, auth.Reply?.ToString() ?? "cancelled by this client");

                                            // RFC 4954 §6, 454: "The client SHOULD NOT prompt the user for another
                                            // password in this case, and should instead notify the user of server
                                            // failure" - so for every 4yz but 432, which is about this user.
                                            result        = auth.Reply is not null && (UInt16) auth.Reply.StatusCode is >= 400 and < 500 and not 432
                                                                ? MailSentStatus.AuthenticationUnavailable
                                                                : MailSentStatus.InvalidLogin;
                                            finalResponse = auth.Reply;
                                            break;

                                        }

                                        authenticated = true;

                                    }

                                    #endregion

                                    #region Pre-checks: REQUIRETLS and message SIZE

                                    // REQUIRETLS (RFC 8689): if the caller demands authenticated TLS, never proceed in the clear.
                                    if (EMailEnvelop.RequireTls && !IsTLSActive)
                                    {
                                        smtpLogger.LogWarning("REQUIRETLS demanded but the connection to {RemoteHost} is not TLS-secured", RemoteHost);
                                        result = MailSentStatus.failed;
                                        break;
                                    }

                                    // RFC 8689 §4.3: "If TLS is to be required, it MUST do so by negotiating
                                    // STARTTLS and REQUIRETLS and including the REQUIRETLS option on the MAIL
                                    // FROM command" - a server that does not offer REQUIRETLS inside TLS would
                                    // take the message and relay it as it likes, in cleartext too.
                                    if (EMailEnvelop.RequireTls && !supportsRequireTls)
                                    {
                                        smtpLogger.LogWarning("REQUIRETLS demanded but {RemoteHost} does not offer REQUIRETLS; the message is not sent", RemoteHost);
                                        result = MailSentStatus.failed;
                                        break;
                                    }

                                    // Serialize once, so we can declare/verify SIZE (RFC 1870) and send the body.
                                    // RFC 5321 §4.4: "A message-originating SMTP system SHOULD NOT send a message
                                    // that already contains a Return-path header field".
                                    var messageLines  = EMailEnvelop.Mail is not null
                                                            ? WireLines([ MailSender.MessageOf(EMailEnvelop) ])
                                                            : [];
                                    var messageBytes  = MessageSize(messageLines);

                                    if (serverMaxSize > 0 && messageBytes > serverMaxSize)
                                    {
                                        smtpLogger.LogWarning("Message ({MessageBytes} B) exceeds the server SIZE limit ({ServerMaxSize} B)", messageBytes, serverMaxSize);
                                        result = MailSentStatus.MessageSizeExceeded;
                                        break;
                                    }

                                    // RFC 5321 §2.4: "An SMTP client that has not successfully negotiated an
                                    // appropriate extension with a particular server MUST NOT transmit messages
                                    // with information in the high-order bit of octets." RFC 6152 §3 leaves two
                                    // ways out: convert the message to 7-bit MIME, or treat the barrier as a
                                    // permanent failure. There is no converter here - re-encoding would also
                                    // break DKIM and OpenPGP signatures over the content - so it is the second,
                                    // before anything is sent.
                                    // BINARYMIME carries 8-bit content as well, over BDAT (RFC 3030 §3).
                                    if (!Capabilities.HasFlag(SmtpCapabilities.EightBitMime) &&
                                        !(Capabilities.HasFlag(SmtpCapabilities.BinaryMime) && Capabilities.HasFlag(SmtpCapabilities.Chunking)) &&
                                        messageLines.Any(line => line.Any(c => c > (Char) 0x7F)))
                                    {
                                        smtpLogger.LogWarning("The message has 8-bit content and {RemoteHost} does not offer 8BITMIME; not sent", RemoteHost);
                                        result = MailSentStatus.EightBitNotSupported;
                                        break;
                                    }

                                    // RFC 3030 §3: binary data - a line of more than 998 octets, a NUL (RFC 2045 §2.7
                                    // to §2.9) - goes as BODY=BINARYMIME, which "can only be used with the "CHUNKING"
                                    // service extension"; to a server that does not offer it "the sender-SMTP MUST
                                    // NOT, under any circumstances, send binary data". 8BITMIME "DOES NOT provide a
                                    // means of transferring an object with the BINARY content-transfer-encoding"
                                    // (RFC 6152 §3). No conversion here either: a permanent failure, before
                                    // anything is sent.
                                    var isBinary     = MessageOctets.IsBinary(messageLines);

                                    if (isBinary &&
                                        !(Capabilities.HasFlag(SmtpCapabilities.BinaryMime) && Capabilities.HasFlag(SmtpCapabilities.Chunking)))
                                    {
                                        smtpLogger.LogWarning("The message has binary data and {RemoteHost} does not offer BINARYMIME with CHUNKING; not sent", RemoteHost);
                                        result = MailSentStatus.BinaryNotSupported;
                                        break;
                                    }

                                    // RFC 6531 §3.2: "If the SMTPUTF8 SMTP extension is not offered by the SMTP
                                    // server, the SMTPUTF8-aware SMTP client MUST NOT transmit an internationalized
                                    // email address and MUST NOT transmit a mail message containing internationalized
                                    // mail headers"; §3.5: "MUST NOT send an internationalized message to an SMTP
                                    // server that does not support SMTPUTF8". There is no downgrade here - rewriting
                                    // the header would break DKIM signatures over it, and the address is the one
                                    // the sender gave -, so it is a permanent failure, before anything is sent.
                                    var needsUtf8    = NeedsSmtpUtf8(EMailEnvelop, messageLines);

                                    if (needsUtf8 && !Capabilities.HasFlag(SmtpCapabilities.UTF8))
                                    {
                                        smtpLogger.LogWarning("The message needs SMTPUTF8 and {RemoteHost} does not offer it; not sent", RemoteHost);
                                        result = MailSentStatus.SmtpUtf8NotSupported;
                                        break;
                                    }

                                    // RFC 3461 §4.4: an ENVID is printable US-ASCII, at most 100 characters as
                                    // xtext. One that is not - a line break in it would end the MAIL command and
                                    // make a command of its own - is the caller's error; nothing is sent.
                                    if (EMailEnvelop.Dsn.EnvIdError is { } envIdError)
                                    {
                                        smtpLogger.LogWarning("{EnvIdError}; the message is not sent", envIdError);
                                        result = MailSentStatus.InvalidEnvelopeId;
                                        break;
                                    }

                                    // RFC 5321 §4.1.2: ASCII control characters "MUST NOT be used in MAIL or RCPT
                                    // commands"; §2.3.8: CR and LF go only as the CRLF that ends a line. An
                                    // envelope address with one in it - a CR LF would end the command and name the
                                    // server a recipient, or a command, of its own - is the caller's error; nothing
                                    // is sent. The address is not logged: it would make log lines of its own too.
                                    if (EMailEnvelop.MailFrom.Take(1).Concat(EMailEnvelop.RcptTo).
                                                     Any(address => SmtpPath.HasControlCharacter(address.Address.ToString())))
                                    {
                                        smtpLogger.LogWarning("An envelope address has a control character in it; the message is not sent");
                                        result = MailSentStatus.InvalidEnvelopeAddress;
                                        break;
                                    }

                                    #endregion

                                    #region MAIL FROM: / RCPT TO:

                                    // Record the transport security state at the moment we submit the message.
                                    tlsActive        = IsTLSActive;

                                    // RFC 3030: with CHUNKING the message goes as BDAT, which BODY=BINARYMIME needs.
                                    var useChunking  = Capabilities.HasFlag(SmtpCapabilities.Chunking);

                                    // A transaction has exactly one MAIL FROM (RFC 5321 §3.3).
                                    var mailFrom     = EMailEnvelop.MailFrom.FirstOrDefault();

                                    // MAIL FROM:<test@example.com>  (no space after the colon, RFC 5321)
                                    var mailFromCommand = "MAIL FROM:<" + (mailFrom?.Address.ToString() ?? "") + ">";

                                    if (isBinary)
                                        mailFromCommand += " BODY=BINARYMIME";      // RFC 3030 §3: binary data, over BDAT
                                    else if (Capabilities.HasFlag(SmtpCapabilities.EightBitMime))
                                        mailFromCommand += " BODY=8BITMIME";
                                    else if (Capabilities.HasFlag(SmtpCapabilities.BinaryMime) && useChunking)
                                        mailFromCommand += " BODY=BINARYMIME";      // RFC 3030 §3: never with DATA

                                    if (needsUtf8)
                                        mailFromCommand += " SMTPUTF8";

                                    // SIZE (RFC 1870): declare the message size so the server can reject early.
                                    if (Capabilities.HasFlag(SmtpCapabilities.Size))
                                        mailFromCommand += $" SIZE={messageBytes}";

                                    // DSN (RFC 3461) / MT-PRIORITY (RFC 6710) / REQUIRETLS (RFC 8689) — the envelope's
                                    // transaction parameters, emitted only when the server advertised the extension.
                                    mailFromCommand += DsnCommands.MailFromParams(EMailEnvelop.Dsn, Capabilities.HasFlag(SmtpCapabilities.Dsn));
                                    mailFromCommand  = MtPriority.AppendMailFromParam(mailFromCommand, EMailEnvelop.Priority, supportsMtPriority);

                                    if (EMailEnvelop.RequireTls)
                                        mailFromCommand += " REQUIRETLS";

                                    // RCPT TO:<user@example.com>  (+ NOTIFY/ORCPT when DSN was requested and supported)
                                    var dsnSupported  = Capabilities.HasFlag(SmtpCapabilities.Dsn);
                                    var rcptCommands  = EMailEnvelop.RcptTo.Select(rcpt => (Recipient: rcpt,
                                                                                            Command:   "RCPT TO:<" + rcpt.Address.ToString() + ">" +
                                                                                                       DsnCommands.RcptToParams(EMailEnvelop.Dsn, rcpt.Address.ToString(), dsnSupported))).
                                                                            ToArray();

                                    // Each recipient's reply is recorded. RFC 5321 §3.3: recipients are accepted or
                                    // refused one by one - the message goes to those accepted, and the result says
                                    // who was refused. Only when nobody was accepted does the transaction end here.
                                    void Accept(EMailAddress Recipient, SMTPExtendedResponse Response)
                                    {

                                        recipientResults.Add(
                                            new SMTPRecipientResult(
                                                Recipient.Address,
                                                Response.StatusCode,
                                                Response.Response,
                                                SMTPSendResult.ExtractEnhancedStatusCode(Response.Response)
                                            )
                                        );

                                    }

                                    // A 2yz accepts the recipient: a 252 as a 250 or a 251.
                                    static Boolean IsAccepted(SMTPExtendedResponse Response)
                                        => Response.StatusCode.IsPositiveCompletion();

                                    static void Check(EMailAddress Recipient, SMTPExtendedResponse Response)
                                    {

                                        if (Response.StatusCode.IsPositiveCompletion())
                                            return;

                                        throw new SMTPClientException(Recipient.Address.ToString() + " => " + Response.StatusCode, Response);

                                    }

                                    if (Capabilities.HasFlag(SmtpCapabilities.Pipelining))
                                    {

                                        // RFC 2920 §3.1: MAIL and RCPT may go out as one group, without waiting for each
                                        // reply - one round trip for the envelope instead of one per command. DATA is
                                        // not part of the group: whether it is sent depends on the RCPT replies. All
                                        // replies are read, also after a refusal, so that none is left to be taken for
                                        // the next command's (RFC 2920 §3.2).
                                        var responses        = await SendCommandsAndReadResponsesAsync([ mailFromCommand, .. rcptCommands.Select(rcpt => rcpt.Command) ], cancellationToken).ConfigureAwait(false);

                                        var mailFromResponse = responses[0];
                                        var rcptResponses    = responses[1..];

                                        if (!mailFromResponse.StatusCode.IsPositiveCompletion())
                                            throw new SMTPClientException("SMTP MAIL FROM command error: " + mailFromResponse.ToString(), mailFromResponse);

                                        for (var i = 0; i < rcptCommands.Length; i++)
                                            Accept(rcptCommands[i].Recipient, rcptResponses[i]);

                                        if (!rcptResponses.Any(IsAccepted))
                                            Check(rcptCommands[0].Recipient, rcptResponses[0]);

                                    }

                                    else
                                    {

                                        var mailFromResponse = await SendCommandAndWaitForResponseAsync(mailFromCommand, cancellationToken).ConfigureAwait(false);
                                        if (!mailFromResponse.StatusCode.IsPositiveCompletion())
                                            throw new SMTPClientException("SMTP MAIL FROM command error: " + mailFromResponse.ToString(), mailFromResponse);

                                        // 250 2.1.5 Ok
                                        var rcptResponses = new List<SMTPExtendedResponse>();
                                        foreach (var (recipient, command) in rcptCommands)
                                        {
                                            var rcptToResponse = await SendCommandAndWaitForResponseAsync(command, cancellationToken).ConfigureAwait(false);
                                            Accept(recipient, rcptToResponse);
                                            rcptResponses.Add(rcptToResponse);
                                        }

                                        if (!rcptResponses.Any(IsAccepted))
                                            Check(rcptCommands[0].Recipient, rcptResponses[0]);

                                    }

                                    #endregion

                                    #region Mail DATA / BDAT

                                    // The complete RFC 5322 message (headers, blank line, body) in its canonical
                                    // serialized order — NOT reconstructed from the header dictionary (whose order
                                    // is not guaranteed and would break DKIM).
                                    SMTPExtendedResponse _FinishedResponse;

                                    if (useChunking)
                                    {

                                        // RFC 3030 §2: the message as one chunk, BDAT <size> LAST - octets as they are,
                                        // no dot-stuffing, no 354 to wait for. The size is the one declared on MAIL.
                                        await SendOctetsAsync([ .. Encoding.ASCII.GetBytes($"BDAT {messageBytes} LAST\r\n"),
                                                                .. Encoding.UTF8.GetBytes(String.Concat(messageLines.Select(line => line + "\r\n"))) ],
                                                              $"BDAT {messageBytes} LAST",
                                                              cancellationToken).ConfigureAwait(false);

                                        // The reply to BDAT LAST is the reply to the end of data (RFC 5321 §4.5.3.2.6).
                                        _FinishedResponse = (await ReadSMTPResponsesAsync(cancellationToken, dataTerminationTimeout).ConfigureAwait(false)).First();
                                        if (!_FinishedResponse.StatusCode.IsPositiveCompletion())
                                            throw new SMTPClientException("SMTP BDAT command error: " + _FinishedResponse.ToString(), _FinishedResponse);

                                    }

                                    else
                                    {

                                        // 354 End data with <CR><LF>.<CR><LF>
                                        var dataResponse = await SendCommandAndWaitForResponseAsync("DATA", cancellationToken).ConfigureAwait(false);
                                        if (!dataResponse.StatusCode.IsPositiveIntermediate())
                                            throw new SMTPClientException("SMTP DATA command error: " + dataResponse.ToString(), dataResponse);

                                        // Dot-stuffed.
                                        if (messageLines.Length > 0)
                                            await SendDataAsync(messageLines, cancellationToken).ConfigureAwait(false);

                                        // .
                                        // 250 2.0.0 Ok: queued as 83398728027
                                        // The server delivers now: 10 minutes, RFC 5321 §4.5.3.2.6. Given up on
                                        // sooner, the message is sent again on the next try - and is there twice.
                                        await SendCommandAsync(".", cancellationToken).ConfigureAwait(false);
                                        _FinishedResponse = (await ReadSMTPResponsesAsync(cancellationToken, dataTerminationTimeout).ConfigureAwait(false)).First();
                                        if (!_FinishedResponse.StatusCode.IsPositiveCompletion())
                                            throw new SMTPClientException("SMTP DATA '.' command error: " + _FinishedResponse.ToString(), _FinishedResponse);

                                    }

                                    #endregion

                                    #region End of data

                                    // The authoritative final acknowledgement ("250 2.0.0 Ok: queued as ...").
                                    finalResponse = _FinishedResponse;

                                    #endregion

                                    // The message is the server's now (RFC 5321 §6.1); QUIT below cannot undo that.
                                    // For every recipient, or for those accepted.
                                    result = recipientResults.All(recipient => recipient.Accepted)
                                                 ? MailSentStatus.ok
                                                 : MailSentStatus.PartiallySent;

                                    break;

                                default:
                                    result        = MailSentStatus.InvalidLogin;
                                    finalResponse = LoginResponse.First();
                                    break;

                            }

                    }

                    }
                    catch (SMTPTimeoutException e)
                    {
                        smtpLogger.LogWarning(e, "SMTP server did not respond in time.");
                        result      = MailSentStatus.Timeout;
                        sessionOpen = false;     // a late reply would be taken for the QUIT's
                    }
                    catch (SMTPConnectionClosedException e)
                    {
                        // "Mean" case: the server dropped the TCP connection. Detected immediately.
                        smtpLogger.LogWarning(e, "SMTP server closed the connection unexpectedly.");
                        result      = MailSentStatus.ConnectionClosed;
                        sessionOpen = false;
                    }
                    catch (Exception e)
                    {
                        smtpLogger.LogError(e, "SMTP send failed.");
                        result        = MailSentStatus.ExceptionOccurred;

                        // RFC 5321 §4.2: "An SMTP client MUST determine its actions only by the reply
                        // code" - so does the program that asked for the message to be sent: after a
                        // 452 it may be sent again, after a 554 not as it is.
                        finalResponse = (e as SMTPClientException)?.Reply;
                    }

                    await EndSessionAsync(sessionOpen, cancellationToken).ConfigureAwait(false);

                    // Retry only transient TRANSPORT failures (a dropped/stalled connection or a failed
                    // connect), bounded by NumberOfRetries. Protocol rejections, auth failures, an
                    // oversized message and, conservatively, any other exception are NOT retried (the
                    // message may already have been accepted, so a resend could duplicate it).
                    if (!IsTransientFailure(result) || attempt >= NumberOfRetries)
                        break;

                    smtpLogger.LogInformation("SMTP send to {RemoteHost} failed transiently ({Result}); retry {Next}/{Max}",
                                              RemoteHost, result, attempt + 1, NumberOfRetries);

                    try   { await Task.Delay(TimeSpan.FromMilliseconds(500 * (attempt + 1)), CancellationToken).ConfigureAwait(false); }
                    catch (OperationCanceledException) { break; }

                  }
                }
                finally
                {
                    sendLock.Release();
                }
            }


            #region Send OnSendEMailResponse event

            var endTime = Timestamp.Now;

            await OnSendEMailResponse.InvokeAllAsync(
                      handler => handler(
                                     endTime,
                                     this,
                                     eventTrackingId,
                                     EMailEnvelop,
                                     RequestTimeout,
                                     result,
                                     endTime - startTime
                                 ),
                      smtpLogger
                  );

            #endregion

            return new SMTPSendResult(
                       Status:           result,
                       EventTrackingId:  eventTrackingId,
                       StatusCode:       finalResponse?.StatusCode,
                       Response:         finalResponse?.Response,
                       Recipients:       recipientResults,
                       Attempts:         attemptsMade,
                       TLSActive:        tlsActive,
                       Authenticated:    authenticated,
                       Runtime:          endTime - startTime
                   );

        }

        #endregion


        #region Dispose()

        public override void Dispose()
        {
            base.Dispose();
        }

        #endregion

    }

}
