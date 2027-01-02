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

using org.GraphDefined.Vanaheimr.Illias;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.Server
{

    public sealed class SMTPSession(TcpClient           client,
                                    SMTPServerConfig    config,
                                    IMailStorage        storage,
                                    DNSVerifier         dnsVerifier,
                                    SMTPServerCertificates? certificates,
                                    IUserStore          userStore,
                                    IMailQueue?         mailQueue,
                                    Boolean             isSubmissionPort,
                                    ConnectionTracker?  connectionTracker,
                                    RateLimitConfig     rateLimitConfig,
                                    ILogger             logger,
                                    Boolean             implicitTls        = false,
                                    DmarcReportService? dmarcReportService = null,
                                    TlsRptIngestor?     tlsRptIngestor     = null,
                                    IRecipientValidator? recipientValidator = null,
                                    IMailSubmission?    mailSubmission     = null,
                                    ISenderValidator?   senderValidator    = null)
    {

        private Stream                         _stream         = client.GetStream();
        // Lines end at CR LF and nowhere else (RFC 5321 §2.3.8); text is Latin1, one char per octet.
        private SMTPLineReader                 _reader         = new(client.GetStream());
        // NewLine must be CRLF regardless of host OS (SMTP requires <CRLF>).
        private StreamWriter                   _writer         = new(client.GetStream(), Encoding.Latin1) { AutoFlush = true, NewLine = "\r\n" };
        private SMTPSessionState               _state          = SMTPSessionState.Connected;
        private String?                        _mailFrom;
        private readonly List<String>          _rcptTo         = [];
        private readonly List<String>          _localRcptTo    = []; // Recipients on local domains
        private readonly List<String>          _remoteRcptTo   = []; // Recipients on remote domains (relay)
        private Boolean                        _tlsActive;
        private readonly System.Net.IPAddress  _clientIp       = ((IPEndPoint) client.Client.RemoteEndPoint!).Address;
        // The address the client reached this server on - a domain literal of it is this server's.
        private readonly System.Net.IPAddress? _serverIp       = (client.Client.LocalEndPoint as IPEndPoint)?.Address;
        private String                         _heloHostname   = "";
        private Boolean                        _extendedSmtp;   // true after EHLO (ESMTP), false after HELO
        private readonly SmtpAuthManager       _authManager    = new (userStore, logger);
        private Boolean                        _inAuthExchange;
        private Boolean                        _timedOut;       // the client was idle past SessionTimeout; 421 sent
        private Boolean                        _clientQuit;     // the client said QUIT; _state is Quit after some 421 as well
        private X509Certificate2?              _clientCertificate;

        // DSN support (RFC 3461)
        private string?                        _dsnEnvId;
        private DsnRet?                        _dsnRet;
        private readonly List<RecipientDsn>    _recipientDsns   = [];

        // MT-PRIORITY (RFC 6710): the priority this server determined (§4.1) - null when MAIL had none
        private SByte?                         _mtPriority;

        // REQUIRETLS support (RFC 8689)
        private bool                           _requireTls;

        // SMTPUTF8 requested on MAIL (RFC 6531)
        private Boolean                        _smtpUtf8;

        // BDAT/CHUNKING support (RFC 3030)
        private bool                           _inBdatSequence;
        private readonly MemoryStream          _bdatBuffer      = new();

        // Rate limiting
        private readonly SessionCounters       _counters        = new();

        // DNS blocklists (RFC 5782): asked once a connection, when first needed.
        private Task<IReadOnlyList<DnsBlocklisting>>? _blocklistings;

        private Task<IReadOnlyList<DnsBlocklisting>> BlocklistingsAsync(CancellationToken ct)

            => _blocklistings ??= config.DnsBlocklists is { } blocklists && !_authManager.IsAuthenticated
                                      ? dnsVerifier.CheckBlocklistsAsync(_clientIp, blocklists, ct)
                                      : Task.FromResult<IReadOnlyList<DnsBlocklisting>>([]);



        public async Task HandleAsync(CancellationToken ct)
        {

            // Register connection for rate limiting
            connectionTracker?.RegisterConnection(_clientIp);

            try
            {
                // Implicit TLS (RFC 8314): the connection is TLS from the very first byte,
                // established before the greeting — there is no plaintext STARTTLS exchange.
                if (implicitTls)
                {
                    if (certificates is null)
                    {
                        logger.Log(LogLevel.Error, "Implicit-TLS connection but no certificate configured; closing");
                        return;
                    }

                    try
                    {
                        await EstablishTlsAsync(ct);
                    }
                    catch (Exception ex)
                    {
                        logger.Log(LogLevel.Error, $"Implicit TLS handshake failed: {ex.Message}");
                        return;
                    }
                }

                await SendResponseAsync(220, $"{ServerName} ESMTP AchimSMTP ready");

                while (!ct.IsCancellationRequested && client.Connected)
                {
                    // Every line is read up to the longer of the two limits: an AUTH command and the
                    // lines of its exchange carry base64 "much longer than normal SMTP commands"
                    // (RFC 4954 §4) - what is neither is held to the command line's.
                    var read = await ReadLineAsync(Math.Max(config.MaxCommandLineLength, config.MaxAuthLineLength), ct);
                    if (read is null)
                        break;

                    var line = read.Value.Text;

                    var tooLong = read.Value.Status == SMTPLineStatus.TooLong ||
                                  (!_inAuthExchange &&
                                   !line.StartsWith("AUTH ", StringComparison.OrdinalIgnoreCase) &&
                                   line.Length + 2 > config.MaxCommandLineLength);

                    // RFC 4954 §4: "If, during an authentication exchange, the server receives a line
                    // that is longer than the server's authentication buffer, the server fails the
                    // AUTH command with the 500 reply" - and the AUTH command is over: the next line
                    // is a command again, not a response to read as base64.
                    if (tooLong && _inAuthExchange)
                    {
                        _inAuthExchange = false;
                        _authManager.Reset();
                        await SendResponseAsync(500, "5.5.6 Authentication exchange line is too long");
                        continue;
                    }

                    // Command line-length limit (RFC 5321 §4.5.3.1.4), enforced while reading.
                    // §4.2.2: "500 Syntax error, command unrecognized (This may include errors
                    // such as command line too long)" - X.5.2, "Syntax error" (RFC 3463 §3.6).
                    // Not X.5.6: that is RFC 4954's "Authentication Exchange line is too long",
                    // the reply above, and it would tell a client that never sent AUTH that
                    // its authentication failed.
                    if (tooLong)
                    {
                        _counters.InvalidCommands++;
                        await SendResponseAsync(500, "5.5.2 Line too long");
                        if (_counters.InvalidCommands >= rateLimitConfig.MaxInvalidCommands)
                        {
                            await SendResponseAsync(421, "4.7.0 Too many errors, closing connection");
                            break;
                        }
                        continue;
                    }

                    // In the AUTH exchange the line is a response, not a command. A bare CR or LF
                    // is not a line end (RFC 5321 §2.3.8) but part of the response, and neither it
                    // nor an octet that is no UTF-8 is in the base64 alphabet - RFC 4954 §4: "If
                    // the server cannot [BASE64] decode any client response, it MUST reject the
                    // AUTH command with a 501 reply (and an enhanced status code of 5.5.2)". So the
                    // same answer as for any response that does not decode, and the AUTH command
                    // is over. Not the 500 of a command line with the exchange left open: the
                    // client took that as the end of its AUTH, and the server read its next
                    // command as the response.
                    if (_inAuthExchange &&
                        (read.Value.Status == SMTPLineStatus.BareLineEnding || !TryDecodeUtf8(line, out _)))
                    {
                        logger.Log(LogLevel.Debug, "C: (credentials)");
                        _authManager.Reset();
                        await HandleAuthResultAsync(AuthHandler.Undecodable, ct);
                        continue;
                    }

                    // A bare CR or LF is not a line end (RFC 5321 §2.3.8), so it is part of this
                    // command — which makes the command invalid, not two commands.
                    if (read.Value.Status == SMTPLineStatus.BareLineEnding)
                    {
                        _counters.InvalidCommands++;
                        await SendResponseAsync(500, "5.5.2 Bare CR or LF in command line");
                        if (_counters.InvalidCommands >= rateLimitConfig.MaxInvalidCommands)
                        {
                            await SendResponseAsync(421, "4.7.0 Too many errors, closing connection");
                            break;
                        }
                        continue;
                    }

                    // The reader hands out one char per octet. Commands are ASCII or, for SMTPUTF8
                    // addresses in MAIL and RCPT, UTF-8 (RFC 6531 §3.3) - decode them as what they
                    // are, or "jöran@…" goes on into storage, the relay queue and Received: as
                    // "jÃ¶ran@…". Octets that are not UTF-8 make the line an invalid command.
                    if (!TryDecodeUtf8(line, out line))
                    {
                        _counters.InvalidCommands++;
                        await SendResponseAsync(500, "5.5.2 Invalid UTF-8 in command line");
                        if (_counters.InvalidCommands >= rateLimitConfig.MaxInvalidCommands)
                        {
                            await SendResponseAsync(421, "4.7.0 Too many errors, closing connection");
                            break;
                        }
                        continue;
                    }

                    // What the client says - but no credentials: an AUTH line carries them in base64
                    // (PLAIN's initial response), the lines of the exchange carry nothing else.
                    logger.Log(LogLevel.Debug, _inAuthExchange
                                                   ? "C: (credentials)"
                                                   : line.StartsWith("AUTH ", StringComparison.OrdinalIgnoreCase) && line.IndexOf(' ', 5) is var space and > 0
                                                         ? $"C: {line[..space]} (credentials)"
                                                         : $"C: {line}");

                    // Handle AUTH exchange specially
                    if (_inAuthExchange)
                    {
                        await ProcessAuthResponseAsync(line, ct);
                        continue;
                    }

                    var (command, args) = ParseCommand(line);

                    if (ArgumentSyntaxError(command, args) is { } syntaxError)
                        await SendResponseAsync(501, syntaxError);
                    else
                        await ProcessCommandAsync(command, args, ct);

                    if (_state == SMTPSessionState.Quit || _timedOut)
                        break;

                    // Check for too many invalid commands
                    if (_counters.InvalidCommands >= rateLimitConfig.MaxInvalidCommands)
                    {
                        logger.Log(LogLevel.Warning, $"Too many invalid commands from {_clientIp}, disconnecting");
                        await SendResponseAsync(421, "4.7.0 Too many errors, closing connection");
                        break;
                    }

                }
            }
            catch (OperationCanceledException)
            {
                logger.Log(LogLevel.Debug, "Session cancelled");
            }
            catch (Exception ex)
            {
                logger.Log(LogLevel.Error, $"Session error: {ex.Message}");
            }
            finally
            {

                // RFC 5321 §3.8: the server closes a connection "After detecting the need to shut
                // down the SMTP service and returning a 421 response code. This response code can
                // be issued after the server receives any command or, if necessary, asynchronously
                // from command receipt" - whatever the session was doing, DATA included: what was
                // not answered with 250 is not taken. Not after QUIT or a timeout, which have had
                // their reply.
                if (ct.IsCancellationRequested && _state != SMTPSessionState.Quit && !_timedOut)
                    await SayShutdownAsync();

                connectionTracker?.UnregisterConnection(_clientIp);
                _bdatBuffer.Dispose();

                // RFC 8446 §6.1: the client is told that the server has no more to say - else it
                // cannot tell the end of the session from a connection somebody else has cut.
                await TLSCloseNotify.SayAsync(_stream);

                // After QUIT the client sends nothing more, and has its 221. In every other case
                // it may still be sending - after a 421 for a BDAT whose chunk cannot be found, it
                // is.
                if (!_clientQuit)
                    await ReadUntilTheClientClosesAsync();

                client.Close();

            }
        }

        /// <summary>
        /// How long a connection is read on after the last reply, for the client to close it.
        /// </summary>
        private static readonly TimeSpan ClosingTimeout = TimeSpan.FromSeconds(2);

        /// <summary>
        /// End the server's half of the connection, and read - and drop - what the client still
        /// sends until it closes its own, for <see cref="ClosingTimeout"/> at most. A socket closed
        /// with octets unread, or that more octets reach afterwards, resets the connection, and a
        /// reset takes from a client on Windows what it has received but not read yet: the 421
        /// that tells it why the connection ends.
        /// </summary>
        private async Task ReadUntilTheClientClosesAsync()
        {
            try
            {

                client.Client.Shutdown(SocketShutdown.Send);

                using var cts  = new CancellationTokenSource(ClosingTimeout);
                var buffer     = new Byte[16 * 1024];

                while (await client.Client.ReceiveAsync(buffer, SocketFlags.None, cts.Token) > 0)
                { }

            }
            catch
            {
                // the client is gone, or its time is up
            }
        }

        /// <summary>
        /// The server is shutting down: "421 4.3.2" (RFC 3463 X.3.2, "System not accepting network
        /// messages") to the client - best effort, and not waited for long: a client that does not
        /// read does not hold the shutdown up.
        /// </summary>
        private async Task SayShutdownAsync()
        {
            try
            {
                await SendResponseAsync(421, $"4.3.2 {ServerName} Service shutting down, closing connection").
                          WaitAsync(TimeSpan.FromSeconds(5));
            }
            catch
            {
                // the client is gone, or does not read
            }
        }

        private async Task ProcessAuthResponseAsync(String response, CancellationToken ct)
        {
            // Handle AUTH cancellation
            if (response == "*")
            {
                _inAuthExchange = false;
                _authManager.Reset();
                await SendResponseAsync(501, "5.7.0 Authentication cancelled");
                return;
            }

            var result = await _authManager.ProcessResponseAsync(response, ct);
            await HandleAuthResultAsync(result, ct);
        }

        private async Task ProcessCommandAsync(String command, String args, CancellationToken ct)
        {

            // RFC 3207 §4: a server that requires TLS "SHOULD return the reply code: 530 Must issue
            // a STARTTLS command first to every command other than NOOP, EHLO, STARTTLS, or QUIT."
            // Not only MAIL: AUTH would put credentials (or a SCRAM exchange that names the user)
            // on the cleartext channel, VRFY and RSET would answer before TLS.
            if (config.RequireStartTls && !_tlsActive &&
                command.ToUpperInvariant() is not ("NOOP" or "EHLO" or "STARTTLS" or "QUIT"))
            {
                await SendResponseAsync(530, "5.7.0 Must issue a STARTTLS command first");
                return;
            }

            switch (command.ToUpperInvariant())
            {

                case "HELO":
                    await HandleHeloAsync(args);
                    break;

                case "EHLO":
                    await HandleEhloAsync(args);
                    break;

                case "STARTTLS":
                    await HandleStartTlsAsync(ct);
                    break;

                case "AUTH":
                    // RFC 5321 §4.2.2: 421 is "Service not available, closing transmission
                    // channel" - the server says it closes the connection, so it does.
                    if (connectionTracker is not null && !connectionTracker.CanAttemptAuth(_clientIp))
                    {
                        logger.Log(LogLevel.Warning, $"Too many authentication attempts from {_clientIp}, disconnecting");
                        await SendResponseAsync(421, "4.7.0 Too many authentication attempts, closing connection");
                        _state = SMTPSessionState.Quit;
                        return;
                    }
                    await HandleAuthAsync(args, ct);
                    break;

                case "MAIL":
                    await HandleMailFromAsync(args, ct);
                    break;

                case "RCPT":
                    await HandleRcptToAsync(args, ct);
                    break;

                case "DATA":
                    await HandleDataAsync(ct);
                    break;

                case "BDAT":
                    await HandleBdatAsync(args, ct);
                    break;

                case "RSET":
                    await HandleRsetAsync();
                    break;

                case "NOOP":
                    await SendResponseAsync(250, "2.0.0 OK");
                    break;

                case "QUIT":
                    await HandleQuitAsync();
                    break;

                case "VRFY":
                    await SendResponseAsync(252, "2.0.0 Cannot verify user, but will accept message and attempt delivery");
                    break;

                // RFC 5321 §4.1.1.8: "SMTP servers SHOULD support HELP without arguments and MAY
                // support it with arguments"; it "may be issued at any time" and changes nothing.
                case "HELP":
                    await SendResponseAsync(214, "2.0.0 Commands: HELO EHLO MAIL RCPT DATA BDAT RSET NOOP QUIT VRFY HELP" +
                                                 (_tlsActive || certificates?.Available != true ? "" : " STARTTLS") +
                                                 (AuthOffered ? " AUTH" : ""));
                    break;

                // EXPN is a command of SMTP this server knows and does not carry out: §4.2.4, "502
                // SHOULD be used when the command is actually recognized by the SMTP server, but
                // not implemented" - and not listed in EHLO (§3.5.2: "if EXPN is supported, it MUST
                // be listed"). Never 250: §3.5.3.
                case "EXPN":
                    await SendResponseAsync(502, "5.5.1 EXPN not implemented");
                    break;

                default:
                    _counters.InvalidCommands++;
                    await SendResponseAsync(500, "5.5.1 Unrecognized command");
                    break;

            }
        }

        private async Task HandleHeloAsync(String hostname)
        {
            hostname      = hostname.Trim();
            _heloHostname = hostname;
            _extendedSmtp = false;
            _state = SMTPSessionState.Greeted;

            // RFC 5321 §4.1.1.1, of EHLO and HELO alike: "The SMTP server identifies itself to
            // the SMTP client in the connection greeting reply and in the response to this
            // command" - the server's name first, as the first line of the reply to EHLO has
            // it. One line: §3.2, "Servers MUST NOT return the extended EHLO-style response to
            // a HELO command".
            await SendResponseAsync(250, $"{ServerName} Hello {hostname}");
        }

        /// <summary>
        /// The most octets a message can have in this session, whatever the configuration says:
        /// a message is held in memory and decoded into one string to be parsed, and no string
        /// is longer than this many characters.
        /// </summary>
        private const Int64 LargestMessageSize = 0x3FFFFFDF;

        /// <summary>
        /// The fixed maximum message size (RFC 1870 §5), or null when none is in force:
        /// <see cref="SMTPServerConfig.MaxMessageSize"/> of 0 or less (RFC 1870 §3, "A parameter
        /// value of 0 (zero) indicates that no fixed maximum message size is in force").
        /// </summary>
        private Int64? FixedMaximumMessageSize
            => config.MaxMessageSize > 0 ? config.MaxMessageSize : null;

        /// <summary>
        /// The refusal of a message of that many octets, or null when it is not too large: 552
        /// over the fixed maximum (RFC 1870 §4: "Any attempt by a client to transfer a message
        /// which is larger than this limit will be rejected with a permanent failure (552) reply
        /// code"); without one, 552 only over what the session can hold at all - RFC 1870 §5,
        /// the limit "may be an implementation artifact", and RFC 3463 X.3.4, "Message too big
        /// for system", "for physical or administrative reasons".
        /// </summary>
        private String? MessageSizeRefusal(UInt64 Size)

            => FixedMaximumMessageSize is { } fixedMaximum && Size > (UInt64) fixedMaximum
                   ? "5.3.4 Message size exceeds fixed maximum message size"
                   : Size > LargestMessageSize
                         ? "5.3.4 Message too big for system"
                         : null;


        private async Task HandleEhloAsync(String hostname)
        {

            hostname        = hostname.Trim();
            _heloHostname   = hostname;
            _extendedSmtp   = true;
            _state          = SMTPSessionState.Greeted;

            var extensions  = new List<String> {
                $"{ServerName} Hello {hostname}",
                $"SIZE {FixedMaximumMessageSize ?? 0}",   // RFC 1870 §3: 0, "no fixed maximum message size is in force"
                "8BITMIME",
                "PIPELINING", // RFC 2920 - command pipelining
                "ENHANCEDSTATUSCODES",
                "CHUNKING",  // RFC 3030 - BDAT command
                "DSN",       // RFC 3461 - Delivery Status Notifications
                "MT-PRIORITY", // RFC 6710 - Message Transfer Priorities
                "SMTPUTF8"   // RFC 6531 - Internationalized Email
            };

            // Asked now and not at the start of the session: a certificate that arrived while
            // the server runs is offered from the next EHLO on.
            if (!_tlsActive && certificates?.Available == true)
                extensions.Add("STARTTLS");

            // REQUIRETLS only available after STARTTLS (RFC 8689)
            if (_tlsActive)
                extensions.Add("REQUIRETLS");

            // Advertise AUTH mechanisms - not before TLS when TLS is required: AUTH would be 530.
            var authMechanisms = config.RequireStartTls && !_tlsActive || !AuthOffered
                                     ? []
                                     : OfferedMechanisms();
            if (authMechanisms.Count > 0)
                extensions.Add($"AUTH {String.Join(' ', authMechanisms)}");

            for (var i = 0; i < extensions.Count - 1; i++)
                await SendResponseAsync(250, extensions[i], multiline: true);

            await SendResponseAsync(250, extensions[^1]);

        }

        // AUTH where mail programs send - and on the MTA port only where the configuration says so.
        private Boolean AuthOffered
            => isSubmissionPort || config.AuthOnMtaPort;

        // What the auth manager could do now, as far as the configuration lets it.
        private List<String> OfferedMechanisms()
            => [ .. _authManager.GetAvailableMechanisms(_tlsActive).
                                 Where(mechanism => config.AuthMechanisms is null ||
                                                    config.AuthMechanisms.Contains(mechanism, StringComparer.OrdinalIgnoreCase)) ];

        private async Task HandleAuthAsync(String args, CancellationToken ct)
        {
            if (_state < SMTPSessionState.Greeted)
            {
                await SendResponseAsync(503, "5.5.1 Say HELO/EHLO first");
                return;
            }

            // Not offered here: on the MTA port, other servers deliver and nobody signs in.
            if (!AuthOffered)
            {
                await SendResponseAsync(502, "5.5.1 AUTH is not offered on this port - mail programs send on the submission port");
                return;
            }

            // RFC 4954 §4: "An AUTH command issued during a mail transaction MUST be rejected
            // with a 503 reply." A transaction is judged under one identity: an AUTH in its middle
            // would let the later RCPTs and the DATA run under another than the MAIL did.
            if (_state >= SMTPSessionState.MailFrom)
            {
                await SendResponseAsync(503, "5.5.1 AUTH not permitted during a mail transaction");
                return;
            }

            if (_authManager.IsAuthenticated)
            {
                await SendResponseAsync(503, "5.5.1 Already authenticated");
                return;
            }

            // Check if PLAIN/LOGIN requires TLS
            var parts = args.Split(' ', 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0)
            {
                await SendResponseAsync(501, "5.5.4 Syntax: AUTH mechanism [initial-response]");
                return;
            }

            var mechanism = parts[0].ToUpperInvariant();

            // A mechanism the configuration leaves out is one this server does not know.
            if (config.AuthMechanisms is { } allowed && !allowed.Contains(mechanism, StringComparer.OrdinalIgnoreCase))
            {
                await SendResponseAsync(504, "5.5.4 Unrecognized authentication type");
                return;
            }

            // PLAIN and LOGIN should require TLS (but allow SCRAM without)
            if (!_tlsActive && (mechanism == "PLAIN" || mechanism == "LOGIN"))
            {
                await SendResponseAsync(538, "5.7.11 Encryption required for requested authentication mechanism");
                return;
            }

            // EXTERNAL requires client certificate
            if (mechanism == "EXTERNAL" && _clientCertificate is null)
            {
                await SendResponseAsync(535, "5.7.8 Client certificate required for EXTERNAL authentication");
                return;
            }

            var startResult = _authManager.StartAuth(mechanism);
            if (startResult.Result == AuthResult.InvalidMechanism)
            {
                await SendAuthRefusalAsync(startResult.ErrorCode, 504, "5.5.4 Unrecognized authentication type");
                return;
            }

            // Check for initial response (AUTH PLAIN <initial-response>)
            if (parts.Length > 1)
            {
                var result = await _authManager.ProcessResponseAsync(parts[1], ct);
                await HandleAuthResultAsync(result, ct);
            }
            else
            {
                // Request initial response
                _inAuthExchange = true;
                await SendResponseAsync(334, startResult.Challenge ?? "");
            }
        }

        private async Task HandleAuthResultAsync(AuthResponse result, CancellationToken ct)
        {
            switch (result.Result)
            {

                case AuthResult.Success:
                    _inAuthExchange = false;
                    var successMsg = result.Message is not null 
                        ? $"2.7.0 Authentication successful {result.Message}"
                        : "2.7.0 Authentication successful";
                    await SendResponseAsync(235, successMsg);
                    logger.Log(LogLevel.Info, $"Authenticated: {result.Username} via {_authManager.AuthenticationMethod}");
                    break;

                case AuthResult.Continue:
                    _inAuthExchange = true;
                    await SendResponseAsync(334, result.Challenge ?? "");
                    break;

                // RFC 4954 §6: the server could not check the credentials - 454, and no failed
                // attempt of the client's: it neither counts nor waits.
                case AuthResult.TemporaryFailure:
                    _inAuthExchange = false;
                    await SendAuthRefusalAsync(result.ErrorCode, 454, "4.7.0 Temporary authentication failure");
                    break;

                case AuthResult.Fail:
                    _inAuthExchange = false;

                    // Count the failure towards MaxAuthAttemptsPerIpPerHour, and make every
                    // guess cost time: the refusal waits AuthFailDelayMs.
                    connectionTracker?.RecordAuthFailure(_clientIp);
                    if (rateLimitConfig.AuthFailDelayMs > 0)
                        await Task.Delay(rateLimitConfig.AuthFailDelayMs, ct);

                    await SendAuthRefusalAsync(result.ErrorCode, 535, "5.7.8 Authentication failed");
                    break;

            }
        }

        /// <summary>
        /// Send an AUTH refusal. The auth handlers and the auth manager phrase it as a whole
        /// reply ("535 5.7.8 Authentication failed", "504 5.5.4 …", "503 5.5.1 …"), so the code
        /// is taken from there; prefixing another one gave "535 535 5.7.8 …", which put the
        /// reply code where RFC 2034 §4 expects the enhanced status code. A text without a
        /// leading code gets the default.
        /// </summary>
        private Task SendAuthRefusalAsync(String? reply, Int32 defaultCode, String defaultText)
        {

            if (reply is { Length: > 4 } &&
                reply[3] == ' '          &&
                reply[..3].All(Char.IsAsciiDigit))
                return SendResponseAsync(Int32.Parse(reply[..3]), reply[4..]);

            return SendResponseAsync(defaultCode, reply ?? defaultText);

        }

        private async Task HandleStartTlsAsync(CancellationToken ct)
        {

            if (certificates?.Available != true)
            {
                await SendResponseAsync(454, "4.7.0 TLS not available");
                return;
            }

            if (_tlsActive)
            {
                await SendResponseAsync(503, "5.5.1 TLS already active");
                return;
            }

            await SendResponseAsync(220, "2.0.0 Ready to start TLS");

            try
            {
                await EstablishTlsAsync(ct);

                // RFC 3207 §4.2: the server MUST discard any knowledge obtained from the client
                // that was not obtained from the TLS negotiation itself - whoever was on the path
                // may have written the cleartext part. That is the mail transaction and a completed
                // AUTH (SCRAM-SHA-256 is offered in cleartext): kept, it vouched for the TLS session
                // without a new AUTH. The client certificate came from the negotiation, and the auth
                // manager's Reset leaves it in place for EXTERNAL.
                ResetTransaction();
                _authManager.Reset();
                _inAuthExchange = false;

                // The client starts over with EHLO.
                _state = SMTPSessionState.Connected;
            }
            catch (Exception ex)
            {
                logger.Log(LogLevel.Error, $"TLS handshake failed: {ex.Message}");
                throw;
            }

        }

        /// <summary>
        /// Perform the server-side TLS handshake on the current stream and switch the reader/
        /// writer over to the encrypted stream. Shared by STARTTLS (RFC 3207) and implicit TLS
        /// (RFC 8314); the caller is responsible for any protocol handshake around it. The client
        /// has the session timeout for all of it (RFC 5321 §4.5.3.2.7), as for a command: without
        /// one, a client that asks for TLS and falls silent keeps its session for as long as it likes.
        /// </summary>
        private async Task EstablishTlsAsync(CancellationToken ct)
        {

            var sslStream = new SslStream(_stream, false, ValidateClientCertificate);

            // The certificate is chosen when the client has said which name it wants (SNI), and
            // asked for anew at every handshake - see SMTPServerConfig.ServerCertificateSelector.
            // It comes with its intermediates, which an MTA does not go and fetch the way a
            // browser does.
            using var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            handshakeCts.CancelAfter(config.SessionTimeout);

            try
            {
                await sslStream.AuthenticateAsServerAsync(
                    (stream, clientHello, state, token) => {

                        var context = certificates?.ContextFor(clientHello.ServerName)
                                          ?? throw new System.Security.Authentication.AuthenticationException(
                                                 $"No server certificate for '{clientHello.ServerName}'.");

                        return ValueTask.FromResult(new SslServerAuthenticationOptions {
                                   ServerCertificateContext   = context,
                                   // A client sends a certificate only when asked for one - a
                                   // CertificateRequest (RFC 8446 §4.3.2, §4.4.2; RFC 5246 §7.4.4) - and
                                   // SslStream sends that only with this set. The certificate is what
                                   // EXTERNAL authenticates by (RFC 4422 Appendix A); a client without
                                   // one goes on without, as ValidateClientCertificate accepts that.
                                   ClientCertificateRequired  = true,
                                   EnabledSslProtocols        = System.Security.Authentication.SslProtocols.Tls12 |
                                                                System.Security.Authentication.SslProtocols.Tls13
                               });

                    },
                    null,
                    handshakeCts.Token
                );
            }
            // No 421: in the middle of a handshake a line of text is no reply, but broken TLS.
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                _timedOut = true;
                throw new TimeoutException($"The client did not complete it within {config.SessionTimeout.TotalSeconds:0.###} s.");
            }

            // RFC 9325 §4.1, §4.2: no RSA key transport, no CBC without encrypt-then-MAC. OpenSSL and
            // .NET agree to none of them by themselves; SChannel does, and .NET has no cipher suite
            // policy for it. Nothing has been said in this session yet, and nothing will be.
            if (TLSCipherSuites.IsWeak(sslStream.NegotiatedCipherSuite))
                throw new System.Security.Authentication.AuthenticationException(
                          $"The client has no better cipher suite than {sslStream.NegotiatedCipherSuite} (RFC 9325 §4).");

            // Replace the reader/writer with fresh ones on the encrypted stream. This also
            // DISCARDS any bytes the old plaintext reader may have buffered past the STARTTLS
            // line — a client MUST NOT pipeline across STARTTLS (RFC 3207 §4.2), so any such
            // pre-TLS plaintext is treated as an injection attempt and dropped, never executed
            // as a post-TLS command (the plaintext-command-injection class, CVE-2011-0411).
            _stream = sslStream;
            _reader = new SMTPLineReader(sslStream);
            _writer = new StreamWriter(sslStream, Encoding.Latin1) { AutoFlush = true, NewLine = "\r\n" };
            _tlsActive = true;

            // Capture client certificate for EXTERNAL auth
            if (sslStream.RemoteCertificate is X509Certificate remoteCert)
            {
                _clientCertificate = new X509Certificate2(remoteCert);
                _authManager.SetClientCertificate(_clientCertificate);
                logger.Log(LogLevel.Info, $"Client certificate: {_clientCertificate.Subject} (Thumbprint: {_clientCertificate.Thumbprint[..8]}...)");
            }

            logger.Log(LogLevel.Info, $"TLS established: {sslStream.SslProtocol}, {sslStream.NegotiatedCipherSuite}");

        }

        private Boolean ValidateClientCertificate(Object            sender,
                                                  X509Certificate?  certificate,
                                                  X509Chain?        chain,
                                                  SslPolicyErrors   sslPolicyErrors)
        {

            // Accept any client certificate (or none) - validation happens during AUTH EXTERNAL
            if (certificate is not null)
            {
                logger.Log(LogLevel.Debug, $"Client presented certificate: {certificate.Subject}");
            }

            return true;

        }

        private async Task HandleMailFromAsync(String args, CancellationToken ct)
        {

            if (_state < SMTPSessionState.Greeted)
            {
                await SendResponseAsync(503, "5.5.1 Say HELO first");
                return;
            }

            // RFC 5321 §4.1.4: "MAIL [...] MUST NOT be sent if a mail transaction is already open";
            // the client ends one with DATA or BDAT LAST, or aborts it with RSET or EHLO. §4.3.2
            // lists 503 for MAIL. Restarting silently dropped recipients the client had seen
            // accepted.
            if (_state >= SMTPSessionState.MailFrom)
            {
                await SendResponseAsync(503, "5.5.1 Nested MAIL command");
                return;
            }

            // RFC 6409 §4.3: "The MSA MUST, by default, issue an error response to the MAIL command
            // if the session has not been authenticated using [SMTP-AUTH]" - "Reply code 530
            // [SMTP-AUTH] is used for this purpose". Not later, at DATA: the client learns it at
            // once, and one that has not authenticated learns nothing from the answers to its
            // RCPTs about which recipients this server has.
            if (isSubmissionPort && config.RequireAuthOnSubmission && !_authManager.IsAuthenticated)
            {
                await SendResponseAsync(530, "5.7.0 Authentication required");
                return;
            }

            // A session that has delivered its share of messages ends here; the client
            // reconnects for the rest, which puts it in front of the per-IP limits again.
            if (_counters.Messages >= rateLimitConfig.MaxMessagesPerSession)
            {
                logger.Log(LogLevel.Warning, $"Too many messages in one session from {_clientIp}, disconnecting");
                await SendResponseAsync(421, "4.7.0 Too many messages in this session, closing connection");
                _state = SMTPSessionState.Quit;
                return;
            }

            // The same for recipients. Counted over the session but refused only here, before a
            // transaction: RFC 5321 §4.5.3.1.8 - "The minimum total number of recipients that
            // MUST be buffered is 100 recipients" - holds for every message, the second in a
            // session included, and a client sends a larger one "in 100-recipient chunks".
            if (_counters.Recipients >= rateLimitConfig.MaxRcptPerSession)
            {
                logger.Log(LogLevel.Warning, $"Too many recipients in one session from {_clientIp}, disconnecting");
                await SendResponseAsync(421, "4.7.0 Too many recipients in this session, closing connection");
                _state = SMTPSessionState.Quit;
                return;
            }

            // RFC 5321 §4.1.2: Reverse-path = Path / "<>", Path = "<" [ A-d-l ":" ] Mailbox ">".
            // The path ends at the ">" after the mailbox - not at one in a quoted local part -
            // and a source route "MUST BE accepted, SHOULD NOT be generated, and SHOULD be
            // ignored": what remains is the mailbox bounces go to.
            if (!SmtpPath.TryParse(args, "FROM:", out var reversePath, out var parameters))
            {
                await SendResponseAsync(501, "5.5.4 Syntax error in MAIL command");
                return;
            }

            // RFC 5321 §4.5.3.1.3: a path of 256 octets at most; §4.5.3.1.9: "501 Path too long".
            // A longer one would be the Return-Path of the message, on a line of more than the 998
            // characters RFC 5322 §2.1.1 allows.
            if (SmtpPath.IsTooLong(reversePath))
            {
                await SendResponseAsync(501, "5.1.7 Path too long");
                return;
            }

            // RFC 6409 §4.2: "The MSA MUST ensure that all domains in the SMTP envelope are fully
            // qualified", "Reply code 554 is to be used to reject a MAIL, RCPT, or DATA command
            // that contains improper domain references". A reverse-path at "intranet" is relayed
            // to a next hop that can only bounce it - to a domain that is none.
            if (ActsAsSubmissionAgent && reversePath.Length > 0 && !IsFullyQualified(ExtractDomain(reversePath)))
            {
                await SendResponseAsync(554, "5.1.8 The sender's domain is not fully qualified (RFC 6409 4.2)");
                return;
            }

            // Unknown parameters are 555, malformed values 501 (RFC 5321 §4.1.1.11) - never
            // silently dropped, which would leave the client believing a request was honoured.
            var (mailParameters, mailParametersError) = ESMTPParameters.Parse(parameters);
            if ((mailParametersError ?? ESMTPParameters.ValidateMail(mailParameters, _extendedSmtp)) is { } mailError)
            {
                await SendResponseAsync(mailError.Code, mailError.Text);
                return;
            }

            // RFC 1870 §6.1: "If the indicated size is larger than the server's fixed maximum
            // message size, the server responds with code 552" - at MAIL, before the client
            // transfers what would only be refused at the end of data. The value is 1*20 digits
            // (checked above), which can exceed UInt64; a value that does is larger than any limit.
            // Without a fixed maximum ("SIZE 0") a declared size is refused only when no session
            // could hold that much at all.
            if (mailParameters.TryGetValue("SIZE", out var declaredSize) &&
                MessageSizeRefusal(UInt64.TryParse(declaredSize, out var size) ? size : UInt64.MaxValue) is { } sizeRefusal)
            {
                await SendResponseAsync(552, sizeRefusal);
                return;
            }

            // RFC 6531 §3.5: "When messages are rejected because the MAIL command requires an ASCII
            // address, the reply-code 550 is returned"; X.6.7 is "Non-ASCII addresses not permitted
            // for that sender/recipient" (RFC 6533 §6). Without the SMTPUTF8 parameter the client
            // has not asked for SMTPUTF8 handling, and the transaction must not need it - a relay
            // could pass the address on to a server that cannot take it.
            if (!mailParameters.ContainsKey("SMTPUTF8") && !Ascii.IsValid(reversePath))
            {
                await SendResponseAsync(550, "5.6.7 Non-ASCII sender address requires SMTPUTF8");
                return;
            }

            // A signed-in account sends from addresses that are its own (RFC 6409 §6.1):
            // the application says which - at MAIL already, so that the mail program hears it.
            if (_authManager.IsAuthenticated && mailSubmission is not null &&
                await mailSubmission.CheckSenderAsync(_authManager.AuthenticatedUser ?? "", reversePath) is { } senderRefused)
            {
                await SendResponseAsync(senderRefused.Code, senderRefused.Text);
                return;
            }

            // The same without an application: RFC 6409 §6.1 has the server "issue an error
            // response to a MAIL command if the address in MAIL FROM appears to have insufficient
            // submission rights, or is not authorized with the authentication used", with "Reply
            // code 550 [...] with an appropriate enhanced status code [...], such as 5.7.1".
            if (reversePath.Length > 0 && await SenderRefusalAsync([ reversePath ], ct) is { } notTheirs)
            {
                await SendResponseAsync(notTheirs.Code, notTheirs.Text);
                return;
            }

            _mailFrom = reversePath;
            _smtpUtf8 = mailParameters.ContainsKey("SMTPUTF8");

            // Parse DSN parameters (RFC 3461)
            var (envId, ret) = DsnParser.ParseMailFromParams(parameters);
            _dsnEnvId = envId;
            _dsnRet   = ret;

            // MT-PRIORITY (RFC 6710 §4.1): the server "MUST NOT allow "upgraded" (positive)
            // priorities from untrusted (e.g., unauthenticated) or unauthorized sources", but MAY
            // let them lower their own. Trusted is a client that signed in; any other is held at 0.
            // A priority the server changes it "SHOULD use the X.3.6 Enhanced Status Code" for,
            // the text beginning with "the new priority, followed by SP".
            var mailReply = "2.1.0 OK";
            _mtPriority   = null;
            if (mailParameters.TryGetValue(MtPriority.Keyword, out var requestedPriority))
            {

                var priority = MtPriority.Parse(requestedPriority);

                // §4.1: "The received MT-PRIORITY parameter value SHOULD be logged"
                logger.Log(LogLevel.Info, $"MT-PRIORITY={requestedPriority} from {_clientIp}");

                if (priority > MtPriority.Default && !_authManager.IsAuthenticated)
                {
                    priority  = MtPriority.Default;
                    mailReply = $"2.3.6 {MtPriority.Format(priority)} Priority lowered: only a client that signed in may raise it";
                }

                _mtPriority = priority;

            }

            // Parse REQUIRETLS (RFC 8689)
            _requireTls = mailParameters.ContainsKey("REQUIRETLS");
            if (_requireTls && !_tlsActive)
            {
                await SendResponseAsync(530, "5.7.0 REQUIRETLS requires active TLS connection");
                return;
            }

            // Reset state
            _rcptTo.Clear();
            _localRcptTo.Clear();
            _remoteRcptTo.Clear();
            _recipientDsns.Clear();
            _inBdatSequence = false;
            _bdatBuffer.SetLength(0);
            _state = SMTPSessionState.MailFrom;

            await SendResponseAsync(250, mailReply);

        }

        private async Task HandleRcptToAsync(String args, CancellationToken ct)
        {

            if (_state < SMTPSessionState.MailFrom)
            {
                await SendResponseAsync(503, "5.5.1 Need MAIL command first");
                return;
            }

            // RFC 5321 §4.1.4: "a mail transaction consists of a transaction beginning command, one
            // or more RCPT commands, and a DATA command, in that order" - and BDAT is that DATA
            // (RFC 3030 §2: "After all MAIL and RCPT responses are collected and processed, the
            // message is sent using a series of BDAT commands"). A recipient named after part of
            // the message was sent is out of order: 503, and the transaction goes on as it was.
            if (_inBdatSequence)
            {
                await SendResponseAsync(503, "5.5.1 RCPT after BDAT");
                return;
            }

            // RFC 5321 §4.1.2: Forward-path = Path - a mailbox, after a source route that is
            // ignored (§4.1.1.3: "Receiving systems MUST recognize source route syntax but SHOULD
            // strip off the source route specification and utilize the domain name associated
            // with the mailbox as if the source route had not been provided").
            if (!SmtpPath.TryParse(args, "TO:", out var forwardPath, out var parameters) || forwardPath.Length == 0)
            {
                await SendResponseAsync(501, "5.5.4 Syntax error in RCPT command");
                return;
            }

            // RFC 5321 §4.5.3.1.3, §4.5.3.1.9: "501 Path too long" - a longer one would go whole
            // into the Received field and into the reports on the message (RFC 5322 §2.1.1).
            if (SmtpPath.IsTooLong(forwardPath))
            {
                await SendResponseAsync(501, "5.1.3 Path too long");
                return;
            }

            // Recipients of this message (RFC 5321 §4.5.3.1.10); those of the whole session are
            // limited at MAIL, see HandleMailFromAsync.
            if (_rcptTo.Count >= config.MaxRecipients)
            {
                await SendResponseAsync(452, "4.5.3 Too many recipients");
                return;
            }

            var recipient       = forwardPath;

            // RFC 6531 §3.5: "When messages are rejected because the RCPT command requires an ASCII
            // address, the reply-code 553 is returned".
            if (!_smtpUtf8 && !Ascii.IsValid(recipient))
            {
                await SendResponseAsync(553, "5.6.7 Non-ASCII recipient address requires SMTPUTF8");
                return;
            }

            // RFC 5321 §4.5.1: "the special case of 'RCPT TO:<Postmaster>' (with no domain
            // specification), MUST be supported" - case-insensitively (§2.4). It is this server's
            // postmaster, delivered locally whatever the relay rules; with the domain filled in,
            // what is stored and acted on afterwards is an ordinary address.
            var isOwnPostmaster = recipient.Equals("postmaster", StringComparison.OrdinalIgnoreCase);
            if (isOwnPostmaster)
                recipient = $"postmaster@{config.Hostname}";

            var recipientDomain = ExtractDomain(recipient);

            // RFC 6409 §4.2, as for MAIL: a recipient at "intranet" would be queued for a domain
            // that is none. The postmaster without a domain is this server's (above).
            if (ActsAsSubmissionAgent && !isOwnPostmaster && !IsFullyQualified(recipientDomain))
            {
                await SendResponseAsync(554, "5.1.2 The recipient's domain is not fully qualified (RFC 6409 4.2)");
                return;
            }

            var (rcptParameters, rcptParametersError) = ESMTPParameters.Parse(parameters);
            if ((rcptParametersError ?? ESMTPParameters.ValidateRcpt(rcptParameters, _extendedSmtp, _smtpUtf8)) is { } rcptError)
            {
                await SendResponseAsync(rcptError.Code, rcptError.Text);
                return;
            }

            var (notify, orcpt) = DsnParser.ParseRcptToParams(parameters);

            // Check if this is a local or remote recipient
            var isLocalRecipient = isOwnPostmaster || config.IsLocalDomain(recipientDomain) || IsOwnAddressLiteral(recipientDomain) ||
                                   IsPostmasterOfThisServer(recipient, recipientDomain);

            if (!isLocalRecipient)
            {
                // Remote recipient = relay request
                // Require authentication to prevent open relay
                if (config.RequireAuthForRelay && !_authManager.IsAuthenticated)
                {
                    logger.Log(LogLevel.Warning,
                        $"Relay denied for {recipient}: not authenticated (from {_clientIp})");
                    await SendResponseAsync(550, "5.7.1 Relay access denied. Authentication required.");
                    return;
                }

                // Somewhere for it to go: the queue, or the application a signed-in client's mail
                // is handed to. Without either, the recipient was taken and the message dropped.
                if (mailQueue is null && (mailSubmission is null || !_authManager.IsAuthenticated))
                {
                    logger.Log(LogLevel.Warning, $"Relay to {recipient} refused: this server relays nothing (from {_clientIp})");
                    await SendResponseAsync(550, "5.7.1 Relay not available on this server");
                    return;
                }

                _remoteRcptTo.Add(recipient);
                logger.Log(LogLevel.Debug, $"Remote recipient (relay): {recipient}");
            }
            else
            {

                // A local recipient that does not exist is refused here, so that the sending
                // server bounces it - not accepted and bounced by us afterwards, to a sender that
                // is, for spam, somebody else. Postmaster is never asked about: RFC 5321 §4.5.1
                // requires it to exist on every domain this server delivers for.
                if (recipientValidator is not null && !isOwnPostmaster && !IsPostmaster(recipient))
                {

                    RecipientCheck check;

                    try
                    {
                        check = await recipientValidator.CheckAsync(recipient, ct);
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception ex)
                    {
                        logger.Log(LogLevel.Error, $"Recipient check for {recipient} failed: {ex.Message}");
                        check = RecipientCheck.TryLater;
                    }

                    switch (check)
                    {

                        case RecipientCheck.Unknown:
                            logger.Log(LogLevel.Info, $"Unknown local recipient {recipient} refused (from {_clientIp})");
                            await SendResponseAsync(550, $"5.1.1 <{recipient}>: Recipient address rejected: no such mailbox");
                            return;

                        case RecipientCheck.TryLater:
                            await SendResponseAsync(451, "4.3.0 Recipient cannot be checked right now, try again later");
                            return;

                        case RecipientCheck.Full:
                            logger.Log(LogLevel.Info, $"Full mailbox of {recipient} refused for now (from {_clientIp})");
                            await SendResponseAsync(452, $"4.2.2 <{recipient}>: Mailbox full, try again later");
                            return;

                    }

                }

                // A client a DNS blocklist names, where that refuses it: all but the
                // postmaster, who must be reachable even for it (RFC 5321 §4.5.1).
                if (config.DnsBlocklists is { Action: DnsBlocklistAction.Reject } && !_authManager.IsAuthenticated &&
                    !isOwnPostmaster && !IsPostmaster(recipient) &&
                    await BlocklistingsAsync(ct) is [ var listing, .. ])
                {
                    logger.Log(LogLevel.Info, $"{_clientIp} is on the DNS blocklist {listing.Name} ({listing.Answer}): {recipient} refused");
                    await SendResponseAsync(554, $"5.7.1 Service unavailable; client host [{_clientIp}] blocked using {listing.Name}");
                    return;
                }

                _localRcptTo.Add(recipient);
                logger.Log(LogLevel.Debug, $"Local recipient: {recipient}");

            }

            // Store DSN info for this recipient
            _recipientDsns.Add(
                new RecipientDsn {
                    Recipient          = recipient,
                    Notify             = notify,
                    OriginalRecipient  = orcpt
                }
            );

            _rcptTo.Add(recipient);
            _counters.Recipients++;
            _state = SMTPSessionState.RcptTo;

            await SendResponseAsync(250, "2.1.5 OK");

        }

        private async Task HandleDataAsync(CancellationToken ct)
        {

            if (_state < SMTPSessionState.RcptTo || _rcptTo.Count == 0)
            {
                await SendResponseAsync(503, "5.5.1 Need RCPT command first");
                return;
            }

            // RFC 3030 §2: "If a DATA statement is issued after a BDAT for the current transaction,
            // a 503 'Bad sequence of commands' MUST be issued." The chunks already received stay;
            // the client can still finish with BDAT ... LAST, or RSET.
            if (_inBdatSequence)
            {
                await SendResponseAsync(503, "5.5.1 DATA after BDAT in the same transaction");
                return;
            }

            // Submission port requires authentication per RFC 6409 - refused at MAIL already
            // (§4.3); this stays as the last word before a message is taken.
            if (isSubmissionPort && config.RequireAuthOnSubmission && !_authManager.IsAuthenticated)
            {
                await SendResponseAsync(530, "5.7.0 Authentication required");
                return;
            }

            // Check message rate limit
            if (connectionTracker is not null && 
                !connectionTracker.CanSendMessage(_clientIp, _authManager.IsAuthenticated))
            {
                await SendResponseAsync(452, "4.7.1 Too many messages, try again later");
                return;
            }

            await SendResponseAsync(354, "Start mail input; end with <CRLF>.<CRLF>");

            var messageBuilder = new StringBuilder();
            var totalSize = 0L;     // counted on after a refusal, until the end of data: no Int32 to wrap round
            int?    errorCode    = null;
            String? errorMessage = null;

            while (true)
            {

                var read = await ReadLineAsync(config.MaxTextLineLength, ct);

                // The connection was lost (or timed out) before the end of data: the
                // transaction did not complete, so nothing of it is delivered.
                if (read is null)
                {
                    ResetTransaction();
                    return;
                }

                var line = read.Value.Text;

                // Only "." between two CR LFs ends the data. A "." next to a bare LF or CR is
                // content (RFC 5321 §2.3.8) — that is the whole of the SMTP smuggling defence.
                if (line == "." && read.Value.Status == SMTPLineStatus.Ok)
                    break;              // end of data

                // Once an error is flagged, keep consuming until the terminator so the
                // connection stays in sync; reject only after the whole DATA block is read.
                if (errorCode is not null)
                    continue;

                // Text line-length limit (RFC 5321 §4.5.3.1.6), enforced while reading.
                if (read.Value.Status == SMTPLineStatus.TooLong)
                {
                    errorCode    = 500;
                    errorMessage = "5.6.0 Line too long";
                    continue;
                }

                if (read.Value.Status == SMTPLineStatus.BareLineEnding)
                {

                    if (config.RejectBareLineEndings)
                    {
                        errorCode    = 550;
                        errorMessage = "5.5.2 Bare CR or LF in message content (RFC 5321 §2.3.8)";
                        continue;
                    }

                    // Normalize: every bare CR or LF becomes a CR LF of its own. The message
                    // stays one message; a "." produced here is an ordinary content line, and
                    // is dot-stuffed again whenever the message is sent onwards.
                    line = line.Replace('\r', '\n').Replace("\n", "\r\n");

                }

                // Dot-unstuffing: remove one leading dot (RFC 5321 §4.5.2)
                if (line.StartsWith('.'))
                    line = line[1..];

                totalSize += line.Length + 2;
                if (MessageSizeRefusal((UInt64) totalSize) is not null)
                {
                    errorCode    = 552;
                    errorMessage = "5.3.4 Message size exceeds maximum";
                    continue;
                }

                // Always terminate lines with CRLF, independent of the host OS.
                messageBuilder.Append(line).Append("\r\n");

            }

            if (errorCode is not null)
            {
                await SendResponseAsync(errorCode.Value, errorMessage!);
                ResetTransaction();
                return;
            }

            // The reader uses Latin1 (1 char == 1 wire byte), so this gives back exactly the
            // octets that arrived - UTF-8 or not. They are decoded for parsing only; what is
            // stored is these octets (mirrors the BDAT path).
            await ProcessReceivedMessageAsync(Encoding.Latin1.GetBytes(messageBuilder.ToString()), ct);

        }


        /// <summary>
        /// Handle BDAT command (RFC 3030 CHUNKING)
        /// BDAT allows sending message data in chunks without dot-stuffing
        /// </summary>
        private async Task HandleBdatAsync(String args, CancellationToken ct)
        {

            // RFC 3030 §2: bdat-cmd ::= "BDAT" SP chunk-size [ SP end-marker ] CR LF,
            // chunk-size ::= 1*DIGIT, end-marker ::= "LAST".
            var parts = args.Split(' ', StringSplitOptions.RemoveEmptyEntries);

            // "The message data is sent immediately after the trailing <CR> <LF> of the BDAT
            // command line": without a size that can be read - none, a sign, LAST where it goes,
            // more digits than an Int64 holds - the chunk is on its way and nobody can tell where
            // it ends. Every line read from here on could be the message's, and none of it may be
            // taken for a command; the only way out is to close the connection, with the 421 that
            // RFC 5321 §3.8 has a server say when it does.
            if (parts.Length < 1 || !TryParseChunkSize(parts[0], out var chunkSize))
            {
                await SendResponseAsync(421, "4.5.4 Syntax: BDAT size [LAST] - the chunk cannot be found, closing connection");
                ResetTransaction();
                _state = SMTPSessionState.Quit;
                return;
            }

            var isLast = parts.Length > 1 && parts[1].Equals("LAST", StringComparison.OrdinalIgnoreCase);

            // From here on the size is known, and RFC 3030 §2 is unconditional: "If a failure
            // occurs after a BDAT command is received, the receiver-SMTP MUST accept and discard
            // the associated message data before sending the appropriate 5XX or 4XX code."
            // Answering first would leave the chunk to be read as commands.
            (Int32 Code, String Text, Boolean Reset)? refusal = null;

            // The size is there, the rest is not the grammar's: an end-marker that is not LAST, an
            // argument after it. Whatever the client meant by it, it is not a chunk the server can
            // tell to be the last or not - RFC 5321 §4.2.2, "501 Syntax error in parameters or
            // arguments", once the chunk is read; the transaction it would have gone into is gone
            // (RFC 3030 §2: "The state resulting from this error is indeterminate").
            if (parts.Length > 2 || parts.Length == 2 && !isLast)
                refusal = (501, "5.5.4 Syntax: BDAT size [LAST]", true);

            else if (_state < SMTPSessionState.RcptTo || _rcptTo.Count == 0)
                refusal = (503, "5.5.1 Need RCPT command first", false);

            // Submission port requires authentication per RFC 6409, as for DATA.
            else if (isSubmissionPort && config.RequireAuthOnSubmission && !_authManager.IsAuthenticated)
                refusal = (530, "5.7.0 Authentication required", false);

            else if (MessageSizeRefusal((UInt64) _bdatBuffer.Length + (UInt64) chunkSize) is not null)
                refusal = (552, "5.3.4 Message size exceeds maximum", true);

            else if (!_inBdatSequence &&
                     connectionTracker is not null &&
                     !connectionTracker.CanSendMessage(_clientIp, _authManager.IsAuthenticated))
                refusal = (452, "4.7.1 Too many messages, try again later", false);

            if (refusal is { } r)
            {

                if (!await ReadChunkAsync(chunkSize, null, ct))
                {
                    ResetTransaction();
                    return;                 // the connection is gone; nobody to answer
                }

                await SendResponseAsync(r.Code, r.Text);

                if (r.Reset)
                    ResetTransaction();

                return;

            }

            _inBdatSequence = true;

            // The octets go straight into the message buffer: binary-safe, no line semantics.
            if (!await ReadChunkAsync(chunkSize, _bdatBuffer, ct))
            {
                ResetTransaction();
                return;
            }

            if (isLast)
            {
                // Process the complete message, as the octets that arrived.
                var rawBytes = _bdatBuffer.ToArray();
                _bdatBuffer.SetLength(0);
                _inBdatSequence = false;

                await ProcessReceivedMessageAsync(rawBytes, ct);
            }
            else
            {
                // More chunks expected
                await SendResponseAsync(250, $"2.0.0 {chunkSize} bytes received, continue");
            }

        }


        /// <summary>
        /// A chunk-size as RFC 3030 §2 has it - 1*DIGIT, ASCII digits only, no sign, no white
        /// space - that fits an Int64.
        /// </summary>
        private static Boolean TryParseChunkSize(String Text, out Int64 Size)
        {

            Size = 0;

            return Text.Length > 0 &&
                   Text.All(Char.IsAsciiDigit) &&
                   Int64.TryParse(Text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out Size);

        }


        /// <summary>
        /// Read a BDAT chunk into <paramref name="destination"/>, or discard it when that is null.
        /// False when the connection was lost or timed out first: RFC 5321 §3.8 lets a server close
        /// the connection after a timeout that "occurs waiting for the client to send a command or
        /// data" - the session timeout is for the next octets, not for the chunk, which may be a
        /// whole message on a slow link.
        /// </summary>
        private async Task<Boolean> ReadChunkAsync(Int64 size, Stream? destination, CancellationToken ct)
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            try
            {
                cts.CancelAfter(config.SessionTimeout);
                return await _reader.ReadExactlyAsync(size, destination, cts.Token, () => cts.CancelAfter(config.SessionTimeout));
            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested && !ct.IsCancellationRequested)
            {
                await SayTimeoutAsync();
                return false;
            }
            catch
            {
                return false;
            }
        }


        /// <summary>
        /// Process a received message (from DATA or BDAT), given as the octets that arrived.
        /// </summary>
        private async Task ProcessReceivedMessageAsync(Byte[] rawBytes, CancellationToken ct)
        {

            var message     = EMailMessage.Parse(rawBytes);
            var rawMessage  = message.RawMessage;

            // RFC 5321 §6.3: "Whatever mechanisms are used, servers MUST contain provisions for
            // detecting and stopping trivial loops" - counting the Received fields, with "a large
            // rejection threshold, normally at least 100". Two servers that forward to each other
            // pass a message back and forth until it outgrows the size limit, a copy queued at
            // every turn. RFC 3463 §3.5: X.4.6, "Routing loop detected".
            var hops = message.Headers.Count(header => header.Key.Equals("Received", StringComparison.OrdinalIgnoreCase));
            if (hops > config.MaxReceivedFields)
            {
                logger.Log(LogLevel.Warning, $"A message from {_mailFrom} ({_clientIp}) has {hops} Received fields: a mail loop; rejected");
                await SendResponseAsync(554, $"5.4.6 Routing loop detected: the message has been through {hops} hops");
                ResetTransaction();
                return;
            }

            // One author, or none (RFC 5322 §3.6): DMARC is anchored on the From: domain and a
            // reader is shown the From: address. Two From: fields, or two addresses in one, would
            // let DMARC pass on the one while the reader sees the other (RFC 7489 §6.6.1).
            if (!_authManager.IsAuthenticated && !HasOneAuthorAtMost(message))
            {
                logger.Log(LogLevel.Warning, $"More than one From: address in a message from {_mailFrom} ({_clientIp}); rejected");
                await SendResponseAsync(550, "5.7.1 A message may name one From: address only (RFC 5322 3.6, RFC 7489 6.6.1)");
                ResetTransaction();
                return;
            }

            // RFC 6409 §8: "Any message forwarded or delivered by the MSA MUST conform to the
            // requirements of [SMTP-MTA] and [MESSAGE-FORMAT]" - and RFC 5322 §3.6: "The only
            // required header fields are the origination date field and the originator address
            // field(s)". Who wrote the message only its client can say: without a From, or with one
            // that names no mailbox at a fully qualified domain (§3.4.1, RFC 6409 §4.2), it is
            // refused (§4.1: 554). The date and an identifier the server can give: RFC 5321 §6.4
            // lets "one used as the target of SMTP as an initial posting (message submission)
            // protocol" add "a message-id field when none appears" and "a date, time, or time
            // zone when none appears" - and RFC 6409 §8.3: "The MSA SHOULD add or replace the
            // 'Message-ID' field, if it lacks it, or it is not valid syntax (as defined by
            // [MESSAGE-FORMAT])"; §8.2: "The MSA MAY add a 'Date' field to the submitted message,
            // if it lacks it, or correct the 'Date' field if it does not conform to
            // [MESSAGE-FORMAT] syntax". Each of the two once (RFC 5322 §3.6), and in its syntax
            // (§3.3, §3.6.4): a Date of ISO 8601, an empty one, a second one, a Message-ID without
            // its angle brackets or its "@" is replaced - the time the message was taken, an
            // identifier of the server's own. Not for mail from other servers: "These changes
            // MUST NOT be applied by an SMTP server that provides an intermediate relay function".
            if (ActsAsSubmissionAgent)
            {

                // RFC 5322 §2.2: "Header fields are lines beginning with a field name". A first
                // line that begins with white space continues no field of the client's: it would
                // continue the Message-ID or the Received line this server puts above it.
                if (MessageFields.BeginsWithAContinuation(rawBytes))
                {
                    logger.Log(LogLevel.Warning, $"A message submitted by {_authManager.AuthenticatedUser} begins with white space, not with a header field; rejected");
                    await SendResponseAsync(554, "5.6.0 The message begins with white space, not with a header field (RFC 5322 2.2, RFC 6409 8)");
                    ResetTransaction();
                    return;
                }

                // Nor is any other line one that has no colon, or no field name of printable
                // US-ASCII before it: "a field name MUST be composed of printable US-ASCII
                // characters" (RFC 5322 §2.2). A reader that takes such a line for the end of the
                // header section finds neither the From nor the Date below it that are checked here.
                if (MessageFields.FirstLineThatIsNoField(rawBytes) is { } lineNumber)
                {
                    logger.Log(LogLevel.Warning, $"Line {lineNumber} of a message submitted by {_authManager.AuthenticatedUser} is in its header section and no header field; rejected");
                    await SendResponseAsync(554, $"5.6.0 Line {lineNumber} of the message is in its header section and no header field (RFC 5322 2.2, RFC 6409 8)");
                    ResetTransaction();
                    return;
                }

                if (!HasFullyQualifiedAuthor(message))
                {
                    logger.Log(LogLevel.Warning, $"A message submitted by {_authManager.AuthenticatedUser} has no From: address at a fully qualified domain; rejected");
                    await SendResponseAsync(554, "5.6.0 The message needs a From: field with an address at a fully qualified domain (RFC 5322 3.6, RFC 6409 8)");
                    ResetTransaction();
                    return;
                }

                // RFC 6409 §4.2: "If the MSA examines or alters the message text in any way,
                // except to add trace header fields [SMTP-MTA], it MUST ensure that all domains in
                // address header fields are fully qualified"; §5.1: "it SHOULD reject messages with
                // illegal address syntax in address header fields" - "reply code 554 [...] after
                // end-of-data, if the message contains invalid addresses in the header". As it
                // looks at the From and puts in a Date and a Message-ID, every address field -
                // "To: <bob@intranet>", "To: bob@", "Cc: a@b@c" - is checked as the From is.
                foreach (var name in MessageFields.AddressFieldNames)
                {
                    foreach (var value in FieldValues(message, name))
                    {
                        if (MessageFields.DomainsOfAddressField(name, value) is not { } domains || !domains.All(IsFullyQualified))
                        {
                            logger.Log(LogLevel.Warning, $"A message submitted by {_authManager.AuthenticatedUser} has a {name}: field of no RFC 5322 addresses at fully qualified domains; rejected");
                            await SendResponseAsync(554, $"5.6.0 The {name}: field needs RFC 5322 addresses at fully qualified domains (RFC 5322 3.4, RFC 6409 4.2, 5.1)");
                            ResetTransaction();
                            return;
                        }
                    }
                }

                // RFC 5322 §3.6 has these fields at most once: which of two To: fields is meant, or
                // which of two From: fields, only the client can say - a reader may show the one
                // and answer the other. RFC 6409 §6.3: "Reply code 554 is used for syntactic
                // problems in the data".
                foreach (var name in MessageFields.FieldNamesAtMostOnce)
                {
                    if (FieldValues(message, name).Length > 1)
                    {
                        logger.Log(LogLevel.Warning, $"A message submitted by {_authManager.AuthenticatedUser} has more than one {name}: field; rejected");
                        await SendResponseAsync(554, $"5.6.0 The message has more than one {name}: field (RFC 5322 3.6, RFC 6409 8)");
                        ResetTransaction();
                        return;
                    }
                }

                // RFC 5322 §3.6.2: "If the from field contains more than one mailbox specification
                // in the mailbox-list, then the sender field, containing the field name "Sender"
                // and a single mailbox specification, MUST appear in the message." RFC 6409 §8.1
                // lets the MSA add one "if the identity of the sender is known" - the server knows
                // the name its client signed in with, not which mailbox that is.
                if (FieldValues(message, "Sender").Length == 0 &&
                    MessageFields.DomainsOfAddressField("From", FieldValues(message, "From")[0]) is { Count: > 1 })
                {
                    logger.Log(LogLevel.Warning, $"A message submitted by {_authManager.AuthenticatedUser} has a From: field of more than one mailbox and no Sender: field; rejected");
                    await SendResponseAsync(554, "5.6.0 A From: field of more than one mailbox needs a Sender: field (RFC 5322 3.6.2, RFC 6409 8)");
                    ResetTransaction();
                    return;
                }

                // Whom the message says it is from is what its reader is shown, and what DMARC is
                // about: the reverse-path checked at MAIL says nothing of it. Every mailbox of the
                // From, and that of the Sender, is one the account may send as (RFC 6409 §6.1).
                if (await SenderRefusalAsync([ .. new[] { "From", "Sender" }.
                                                      SelectMany(name => FieldValues(message, name).
                                                                             SelectMany(value => MessageFields.MailboxesOfAddressField(name, value) ?? [ value ])) ],
                                             ct) is { } authorRefused)
                {
                    await SendResponseAsync(authorRefused.Code, authorRefused.Text);
                    ResetTransaction();
                    return;
                }

                var completion = "";
                var replaced   = new List<String>();

                var dates      = FieldValues(message, "Date");
                if (dates.Length != 1 || !MessageFields.IsDateTime(dates[0]))
                {
                    completion += "Date: " + DateTimeOffset.UtcNow.ToString("ddd, dd MMM yyyy HH:mm:ss '+0000'", System.Globalization.CultureInfo.InvariantCulture) + "\r\n";
                    if (dates.Length > 0)
                        replaced.Add("Date");
                }

                var messageIds = FieldValues(message, "Message-ID");
                if (messageIds.Length != 1 || !MessageFields.IsMessageId(messageIds[0]))
                {
                    completion += $"Message-ID: <{UUIDv7.Generate().ToString("N")}@{ServerName}>\r\n";
                    if (messageIds.Length > 0)
                        replaced.Add("Message-ID");
                }

                if (replaced.Count > 0)
                    logger.Log(LogLevel.Info, $"A message submitted by {_authManager.AuthenticatedUser}: its {String.Join(" and ", replaced)} - of no RFC 5322 syntax, or more than one - replaced by the server's own");

                if (completion.Length > 0)
                {
                    rawBytes   = [ .. Encoding.ASCII.GetBytes(completion), .. MessageFields.Without(rawBytes, replaced) ];
                    message    = EMailMessage.Parse(rawBytes);
                    rawMessage = message.RawMessage;
                }

            }

            // Perform DNS verification (for inbound mail from other servers). A null reverse-path -
            // a bounce, a receipt - or one without a domain is checked on the HELO identity
            // (RFC 7208 §2.4, RFC 7489 §4.1); DKIM and DMARC are checked on every message, as
            // anybody can write any From: into a bounce.
            var mailFromDomain = ExtractDomain(_mailFrom ?? "");
            var heloDomain     = IsDomainName(_heloHostname) ? _heloHostname.TrimEnd('.') : "";
            var senderDomain   = mailFromDomain.Length > 0 ? mailFromDomain : heloDomain;
            DnsVerificationResult? verification = null;
            var dmarcQuarantine = false;

            // Mail for the postmaster - of this server, or of a domain it delivers for - and for
            // nobody else. RFC 5321 §4.5.1: "SMTP systems are expected to make every reasonable
            // effort to accept mail directed to Postmaster from any other system on the Internet."
            // A domain whose SPF record leaves out one of its servers, or whose signatures broke, has
            // its mail refused here, and it is from there that somebody writes to ask why: this
            // mail is taken, whatever SPF and DMARC say of it, and says so in its
            // Authentication-Results. One message has one reply to its end of data: with another
            // recipient beside the postmaster, it is judged as that one's mail.
            var onlyForPostmaster = _remoteRcptTo.Count == 0 &&
                                    _localRcptTo. Count >  0 &&
                                    _localRcptTo.All(IsPostmaster);

            IReadOnlyList<DnsBlocklisting> blocklistings = [];

            if (!_authManager.IsAuthenticated)
            {
                // Only verify external mail (not from authenticated local users)
                verification = await dnsVerifier.VerifyAsync(
                    senderDomain,
                    _clientIp,
                    mailFromDomain.Length > 0 ? _mailFrom ?? "" : "",
                    _heloHostname,
                    message,
                    ct,
                    checkSpf:   config.VerifySpf,
                    checkDkim:  config.VerifyDkim,
                    checkDmarc: config.VerifyDmarc
                );

                // The DNS blocklists that name the client: marked, for the storage to decide -
                // where they refuse, only what came for the postmaster gets this far.
                if (config.DnsBlocklists is not null && _localRcptTo.Count > 0)
                    blocklistings = await BlocklistingsAsync(ct);

                if (blocklistings.Count > 0)
                    verification = verification with { Blocklists = [.. blocklistings.Select(listing => listing.Name)] };

                // RFC 9989 §7.4: "Mail Receivers MUST NOT reject incoming messages solely on the basis of
                // a "p=reject" policy by the sending domain" - what else speaks against the message is an
                // SPF record of the domain that disowns the client, or what the operator knows. Without
                // that it is treated "as if the policy were "p=quarantine"", and so is the postmaster's
                // mail. What is done with the message is what the storage and the aggregate report are
                // told (§5.4: the deviation and its reason "via feedback reporting").
                if (verification.DmarcDetail is { Disposition: DmarcDisposition.Reject } requested &&
                    (onlyForPostmaster ||
                     !(DisownedBySpf(verification) || config.RejectOnDmarcPolicy?.Invoke(verification, _clientIp) == true)))
                {
                    verification = verification with {
                                       DmarcDetail = requested with {
                                                         Disposition            = DmarcDisposition.Quarantine,
                                                         ExemptedByLocalPolicy  = true
                                                     }
                                   };
                }

                message.Verification = verification;

                LogVerificationResult(verification);

                // === DMARC REPORTING (RFC 7489 §7) ===
                // Record every DMARC-evaluated message (pass or fail) for aggregate reports;
                // hand every one whose policy asks for failure reports (ruf=) to the reporter,
                // which decides by fo= (RFC 7489 §6.3) - fo=1, d and s report messages that
                // passed DMARC too. Done here so it runs on all paths, including the
                // reject/quarantine early-returns below. The disposition is already baked into
                // the evaluation by the verifier, or for the postmaster's mail above.
                if (verification.DmarcDetail is { } dmarcEval)
                {
                    dmarcReportService?.RecordInbound(dmarcEval, _clientIp);

                    if (!String.IsNullOrEmpty(dmarcEval.Ruf) && dmarcReportService is not null)
                    {
                        var headerBlock = ExtractHeaderBlock(rawBytes);
                        var authResults = $"{ServerName}; dmarc={dmarcEval.Result switch { DmarcResult.Pass => "pass", DmarcResult.TempError => "temperror", _ => "fail" }} header.from={dmarcEval.HeaderFromDomain}";
                        // Fire-and-forget: forensic sending does a DNS consent lookup we don't
                        // want to block the inbound DATA acknowledgement on.
                        _ = dmarcReportService.SendForensicAsync(dmarcEval, _clientIp, headerBlock, _mailFrom ?? "", authResults, ct);
                    }
                }

                // === SPF HARD-FAIL REJECT ===
                // Only when nothing else vouches for the author. A message another server
                // forwarded fails SPF for the domain of its envelope, while the author's own
                // DKIM signature still holds and DMARC passes on it - rejected on SPF first,
                // it would never get there (RFC 9989 §7.1). Without such a signature, "-all"
                // means what it says (RFC 7208 §8.4) - but to the postmaster.
                if (verification.Spf == SPFResult.Fail)
                {

                    if (verification.DkimAligned)
                        logger.Log(LogLevel.Info, $"SPF hard-fail for {_mailFrom} from {_clientIp}, but the author's DKIM signature ({verification.DkimDomain}) holds - forwarded, not rejected");

                    else if (onlyForPostmaster)
                        logger.Log(LogLevel.Info, $"SPF hard-fail for {_mailFrom} from {_clientIp}, but for the postmaster - not rejected");

                    else
                    {
                        logger.Log(LogLevel.Warning, $"SPF hard-fail for {_mailFrom} from {_clientIp}");
                        // RFC 7372 §4: "If a receiving server performs multiple authentication checks
                        // and more than one of them fails, thus warranting rejection of the message,
                        // the SMTP server SHOULD use the code that indicates multiple methods failed
                        // rather than only reporting the first one that failed" - X.7.26.
                        await SendResponseAsync(550, verification.Dkim == DkimResult.Fail
                                                         ? $"5.7.26 SPF and DKIM validation failed: {senderDomain} does not authorize {_clientIp}, and no DKIM signature holds"
                                                         : $"5.7.23 SPF validation failed: {senderDomain} does not authorize {_clientIp}");
                        ResetTransaction();
                        return;
                    }

                }

                // === DKIM ===
                // DKIM is advisory (RFC 6376 §6.1): a broken/absent signature is not by itself
                // a reason to reject. The result is recorded in Authentication-Results and left
                // to DMARC (and downstream filters). Only log it here.
                if (verification.Dkim == DkimResult.Fail)
                    logger.Log(LogLevel.Info, $"DKIM verification failed for message from {_mailFrom} (advisory, not rejecting)");

                // === DMARC POLICY ENFORCEMENT ===
                // A valid ARC chain spares nothing here: anybody can seal one, and without a
                // list of sealers this server trusts - whom to trust is the receiver's choice
                // (RFC 8617) - it says only that somebody did. The lists that would break the
                // signature of a p=reject author mostly write a From: of their own and pass
                // DMARC on that (Mailman's DMARC mitigation, Google Groups).
                if (verification.Dmarc == DmarcResult.Fail)
                {

                    var dmarcPolicy  = verification.DmarcPolicy?.ToLowerInvariant() ?? "none";

                    // The domain whose policy it is: the author's, or its organizational domain
                    // (RFC 7489 §6.6.3) - not the reverse-path's, which may be another one. It
                    // comes from the From: field, and is named in a reply only if it is a name.
                    var policyDomain = AuthenticationResultsFields.DomainPvalue(verification.DmarcDetail?.PolicyDomain) ?? "the author's domain";

                    switch (dmarcPolicy)
                    {

                        // Refused only when more than the policy speaks against it, and never the
                        // postmaster's mail - decided above, before the report was told.
                        case "reject" when verification.DmarcDetail?.Disposition != DmarcDisposition.Reject:
                            logger.Log(LogLevel.Info, $"DMARC reject policy of {policyDomain}, and nothing else against the message - marking as suspicious, not rejected");
                            dmarcQuarantine = true;
                            break;

                        case "reject":
                            logger.Log(LogLevel.Warning, $"DMARC reject policy of {policyDomain}");
                            await SendResponseAsync(550, $"5.7.1 DMARC policy violation: the policy of {policyDomain} is reject");
                            ResetTransaction();
                            return;

                        case "quarantine":
                            logger.Log(LogLevel.Warning, $"DMARC quarantine policy of {policyDomain} - marking as suspicious");
                            dmarcQuarantine = true;
                            break;

                        case "none":
                        default:
                            // Log but deliver
                            logger.Log(LogLevel.Info, $"DMARC failed but the policy of {policyDomain} is {dmarcPolicy}");
                            break;

                    }

                }
            }

            // Record message for rate limiting
            connectionTracker?.RecordMessage(_clientIp);
            _counters.Messages++;

            // Prepend trace information (RFC 5321 §4.4). Done after verification so SPF/DKIM/DMARC
            // run on the original message; the stamped copy is what we store and relay.
            // Authentication-Results (RFC 8601) goes above the Received header of this hop.
            var traceHeaders = "";
            if (verification is not null)
                traceHeaders += BuildAuthenticationResultsHeader(verification, senderDomain, mailFromDomain.Length > 0, ExtractDomain(message.From ?? ""));
            traceHeaders += await BuildReceivedHeaderAsync(ct);
            if (dmarcQuarantine)
                traceHeaders += "X-DMARC-Quarantine: true\r\n";
            if (blocklistings.Count > 0)
                traceHeaders += $"X-DNSBL: {String.Join(", ", blocklistings.Select(listing => $"{listing.Name}={listing.Answer}"))}\r\n";

            // RFC 8601 §5: "an MTA for example.com receiving a message MUST delete or otherwise
            // obscure any instance of this header field bearing an authentication service
            // identifier indicating that the header field was added within example.com prior to
            // adding its own header fields" - and one of a version it does not know. Not before
            // the verification: a signature that covers such a field was made over it.
            rawBytes = AuthenticationResultsFields.WithoutForeign(rawBytes, config.Hostname);

            // A first line that begins with white space would continue the last field put above it
            // (RFC 5322 §2.2.3): its sender would write on in this server's Received line - whose
            // date-time is the last of it (RFC 5321 §4.4: Stamp) - or behind the "true" of
            // X-DMARC-Quarantine. It gets a field name of its own. Not refused: "Server SMTP
            // systems SHOULD NOT reject messages based on perceived defects in the RFC 822 or MIME
            // (RFC 2045 [21]) message header section or message body" (§3.3); and not left out: the
            // octets that arrived stay as they are, the fields a signature covers among them.
            if (MessageFields.BeginsWithAContinuation(rawBytes))
                traceHeaders += "X-Stray-Line:\r\n";

            // The trace headers go in front of the octets that arrived, not of their decoding:
            // a body in ISO-8859-1 stays ISO-8859-1, and a signature over it stays valid.
            var traceBytes     = Encoding.UTF8.GetBytes(traceHeaders);
            var stampedBytes   = new Byte[traceBytes.Length + rawBytes.Length];
            traceBytes.CopyTo(stampedBytes, 0);
            rawBytes.  CopyTo(stampedBytes, traceBytes.Length);

            var stampedMessage = EMailMessage.Parse(stampedBytes);
            var stampedRaw     = stampedMessage.RawMessage;
            stampedMessage.Verification = verification;

            // A signed-in client's message is the application's (RFC 6409): all of it, every
            // recipient - here and elsewhere - with the account. Neither stored nor queued here.
            if (_authManager.IsAuthenticated && mailSubmission is not null)
            {

                SMTPRefusal? refusal;

                try
                {
                    refusal = await mailSubmission.SubmitAsync(stampedMessage, _authManager.AuthenticatedUser ?? "", _mailFrom ?? "", [ .. _rcptTo ], ct);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    logger.Log(LogLevel.Error, $"Submitting the message of {_authManager.AuthenticatedUser} failed: {ex.Message}");
                    await SendResponseAsync(451, "4.3.0 Requested action aborted: local error in processing");
                    ResetTransaction();
                    return;
                }

                if (refusal is not null)
                    await SendResponseAsync(refusal.Code, refusal.Text);

                else
                {
                    logger.Log(LogLevel.Info, $"Submitted by {_authManager.AuthenticatedUser}: {_rcptTo.Count} recipient(s)");
                    await SendResponseAsync(250, "2.0.0 OK: Message accepted for delivery");
                }

                ResetTransaction();
                return;

            }

            // Determine what to do with the message
            var hasLocalRecipients = _localRcptTo.Count > 0;
            var hasRemoteRecipients = _remoteRcptTo.Count > 0;

            logger.Log(LogLevel.Info,
                $"Message from {_mailFrom}: {_localRcptTo.Count} local, {_remoteRcptTo.Count} remote recipients");

            // The local recipients whose copy is in the mail store.
            var storedRcptTo = new List<String>();

            // The copies of this transaction in the queue, by their ids: taken back when the
            // transaction ends without a 250 after all.
            var queuedIds    = new List<String>();

            // Queue for outbound delivery for remote recipients (relay) - before the local copies
            // are stored: a copy in the queue can be taken back, one in a mailbox cannot.
            //
            // A queue that fails - a full disk, a database away - is a temporary failure of this
            // server, as a store that fails is, and the client is told so: 451, and the copies
            // queued for the domains before are taken back. RFC 5321 §4.2.5: after 4yz at the end
            // of data the server "MUST NOT make a subsequent attempt to deliver that message. The
            // SMTP client retains responsibility for the delivery of that message" - and sends it
            // again, to every recipient. Before, the exception ended the session without a reply,
            // where §3.8 has it that "An SMTP server MUST NOT intentionally close the connection
            // under normal operational circumstances", and the copies queued and stored before it
            // stayed: the client's retry delivered them twice.
            if (hasRemoteRecipients && mailQueue is not null)
            {
                // This should only happen if user is authenticated (checked in RCPT TO)
                // But double-check here for safety
                if (!_authManager.IsAuthenticated && config.RequireAuthForRelay)
                {
                    logger.Log(LogLevel.Error, "BUG: Remote recipients without auth - this should not happen!");
                    await SendResponseAsync(550, "5.7.1 Relay access denied");
                    ResetTransaction();
                    return;
                }

                // One copy for the recipients of one domain, however its name is written. RFC 5321
                // §4.5.4.1: when the server "to which a copy of the message is to be sent is the same
                // for multiple recipients, then only one copy of the message SHOULD be transmitted";
                // §2.4: "Mailbox domains follow normal DNS rules and are hence not case sensitive",
                // and a U-label is its A-label (RFC 5890 §2.3.2.1).
                var recipientsByDomain = _remoteRcptTo
                    .Where  (r => ExtractDomain(r).Length > 0)
                    .GroupBy(r => Idna.Key(ExtractDomain(r)));

                try
                {
                    foreach (var domainGroup in recipientsByDomain)
                    {
                        var mailId = $"{UUIDv7.Generate():N}-{domainGroup.Key}";

                        await mailQueue.EnqueueAsync(QueuedCopy(mailId, domainGroup.Key, [ .. domainGroup ], null, stampedRaw, stampedBytes), ct);
                        queuedIds.Add(mailId);

                        logger.Log(LogLevel.Info, $"Queued for relay to {domainGroup.Key}: {domainGroup.Count()} recipients");
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    await TakeBackAsync(queuedIds);
                    throw;
                }
                catch (Exception ex)
                {
                    logger.Log(LogLevel.Error, $"Queuing the message from {_mailFrom} for relay failed: {ex.Message}");
                    await TakeBackAsync(queuedIds);
                    await SendResponseAsync(451, "4.3.0 Requested action aborted: local error in processing");
                    ResetTransaction();
                    return;
                }
            }

            // Store locally for local recipients
            string? filePath = null;

            if (hasLocalRecipients)
            {

                // A store that fails - a full disk, a database away - is a temporary failure of
                // this server, and the client is told so: 451, and it tries again later. Before,
                // the exception ended the session without a reply, which a client can only read
                // as a dropped connection. The copies queued for relay above are taken back then.
                //
                // A store that fails after a copy for other recipients is stored - or queued for
                // relay, which the queue may have begun to deliver by now - is not that: RFC
                // 5321 §4.2.5, after 4yz the server "MUST NOT make a subsequent attempt to deliver
                // that message. The SMTP client retains responsibility for the delivery of that
                // message" - and sends it again, to every recipient, those with a copy already
                // too. Here the message is taken instead (250: the server "accepts responsibility
                // for [...] retrying delivery"), and the copies not stored go to the queue, which
                // tries the store again and tells the sender when it gives up (§6.1). Without a
                // queue there is nowhere to keep them: 451, and a copy twice rather than none.
                var unstored = new List<(String? OriginalRecipient, String[] Recipients)>();

                try
                {

                    // RFC 8098 §2.3: "if the ORCPT information is available, the delivering MTA
                    // SHOULD insert an Original-Recipient header field at the beginning of the
                    // message (along with the Return-Path header field)" - the only way a mail
                    // client learns the address to return in its MDN. The field names the original
                    // address of one recipient, so the recipients are stored in groups of the same
                    // ORCPT, each with its own field in front; those without one - or with one that
                    // is their own address - get the message as it is, all together, as before.
                    //
                    // Above all of it, the Return-Path. RFC 5321 §4.4: "When the delivery SMTP
                    // server makes the "final delivery" of a message, it inserts a return-path
                    // line at the beginning of the mail data. This use of return-path is
                    // required; mail systems MUST support it" - Return-path-line = "Return-Path:"
                    // FWS Reverse-path. And "exactly one return path SHOULD be present when the
                    // message is delivered": a Return-Path the message came with is the
                    // client's word for where errors go, and goes ("SMTP servers making final
                    // delivery MAY remove Return-path header fields before adding their own").
                    var returnPath = Encoding.UTF8.GetBytes($"Return-Path: <{_mailFrom ?? ""}>\r\n");
                    var delivery   = WithoutReturnPath(stampedBytes);

                    var groups = _localRcptTo.GroupBy(OriginalRecipientField).ToList();

                    for (var i = 0; i < groups.Count; i++)
                    {

                        var group     = groups[i];

                        var delivered = EMailMessage.Parse([ .. returnPath,
                                                             .. (group.Key is null ? [] : Encoding.UTF8.GetBytes(group.Key)),
                                                             .. delivery ]);

                        delivered.Verification = verification;

                        try
                        {

                            var path = await storage.StoreAsync(delivered, _mailFrom ?? "<>", [ .. group ], ct);

                            filePath ??= path;
                            storedRcptTo.AddRange(group);

                        }
                        catch (Exception ex) when ((storedRcptTo.Count > 0 || queuedIds.Count > 0) && mailQueue is not null &&
                                                   !(ex is OperationCanceledException && ct.IsCancellationRequested))
                        {
                            logger.Log(LogLevel.Error, $"Storing the message from {_mailFrom} for {String.Join(", ", group)} failed after other copies were stored or queued, queued for another try: {ex.Message}");
                            unstored.AddRange(groups.Skip(i).Select(rest => (rest.Key, rest.ToArray())));
                            break;
                        }

                    }

                    // One copy for the recipients of one domain, as the relay queues them; with
                    // its Original-Recipient, which the queue's local delivery keeps behind the
                    // Return-Path it puts in front.
                    foreach (var (originalRecipient, recipients) in unstored)
                        foreach (var domainGroup in recipients.GroupBy(r => Idna.Key(ExtractDomain(r))))
                        {

                            var mailId = $"{UUIDv7.Generate():N}-{domainGroup.Key}";

                            await mailQueue!.EnqueueAsync(QueuedCopy(mailId,
                                                                     domainGroup.Key,
                                                                     [ .. domainGroup ],
                                                                     originalRecipient,
                                                                     stampedRaw,
                                                                     stampedBytes),
                                                          ct);

                            queuedIds.Add(mailId);

                        }

                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    await TakeBackAsync(queuedIds);
                    throw;
                }
                catch (Exception ex)
                {
                    // Nothing stored - or copies stored, and the queue failed for the rest: they
                    // stay, and the client's retry gives them a copy twice rather than the rest none.
                    logger.Log(LogLevel.Error, $"Storing the message from {_mailFrom} failed: {ex.Message}");
                    await TakeBackAsync(queuedIds);
                    await SendResponseAsync(451, "4.3.0 Requested action aborted: local error in processing");
                    ResetTransaction();
                    return;
                }

                logger.Log(LogLevel.Info, $"Stored locally: {Path.GetFileName(filePath)}");

                // TLS-RPT (RFC 8460) inbound: if this is a TLS report delivered to our rua
                // mailbox, decompress + parse it and record a summary (best-effort side effect) -
                // where its reporter signed it: anybody can send a report with any numbers in it,
                // and one without that signature "MUST be ignored by the recipient" (§3).
                if (tlsRptIngestor is not null && TlsRptIngestor.IsTlsRptReport(stampedMessage))
                {
                    if (await dnsVerifier.IsSignedTlsReportAsync(message, ct))
                        tlsRptIngestor.Ingest(stampedMessage);
                    else
                        logger.Log(LogLevel.Warning, $"TLS-RPT ingest: the report from {_mailFrom} has no valid DKIM signature of its From domain, and is ignored (RFC 8460 §3)");
                }

                // Positive delivery DSN (RFC 3461): the message reached a local mailbox, so issue an
                // Action: delivered notification for every local recipient that requested NOTIFY=SUCCESS.
                // (Needs the outbound queue to send the report back to the sender.) RFC 6710 §4.6: the
                // report goes with "the priority value of the message" - the one this server determined.
                // Only for the copies stored: a queued one has its report from the queue, once delivered.
                if (mailQueue is not null)
                {
                    var localDsns = _recipientDsns.Where(r => storedRcptTo.Contains(r.Recipient)).ToList();
                    // The message is delivered by now: a queue that fails for the report loses the
                    // report (RFC 3461 §5.2.3: "the MTA MUST issue a "delivered" DSN"), and is
                    // no reason to have the client send the message again - nor to close the
                    // connection without a reply.
                    if (localDsns.Any(r => r.ReportsSuccess))
                    {
                        try
                        {
                            await new BounceHandler(config, mailQueue, logger).SendLocalDeliveryNotificationAsync(
                                _mailFrom ?? "", localDsns, stampedBytes, _dsnEnvId, _dsnRet, ct, _mtPriority ?? MtPriority.Default);
                        }
                        catch (Exception ex) when (!(ex is OperationCanceledException && ct.IsCancellationRequested))
                        {
                            logger.Log(LogLevel.Error, $"Queuing the delivery report to {_mailFrom} failed, it is lost: {ex.Message}");
                        }
                    }
                }
            }

            // Also store a copy locally for remote mail if configured (for sent mail archive)
            if (hasRemoteRecipients && !hasLocalRecipients)
            {
                // Optionally store sent mail - for now just log
                logger.Log(LogLevel.Debug, "Outbound-only message (not stored locally)");
            }

            await SendResponseAsync(250, "2.0.0 OK: Message accepted for delivery");
            ResetTransaction();

        }


        /// <summary>
        /// Takes the copies of this transaction with the given ids back out of the queue, as far
        /// as the queue lets it: the transaction ends without a 250, and the client sends the
        /// message again. A copy the queue has begun to deliver may go out still.
        /// </summary>
        private async Task TakeBackAsync(IEnumerable<String> Ids)
        {
            foreach (var id in Ids)
            {
                try
                {
                    await mailQueue!.RemoveAsync(id, CancellationToken.None);
                    logger.Log(LogLevel.Info, $"Taken back out of the queue: {id}");
                }
                catch (Exception ex)
                {
                    logger.Log(LogLevel.Error, $"Taking {id} back out of the queue failed, it stays queued: {ex.Message}");
                }
            }
        }


        /// <summary>
        /// A copy of the message of this transaction for the queue, for the given recipients of
        /// one domain - relayed, or one of this server's own whose copy the mail store did not
        /// take.
        /// </summary>
        /// <param name="Id">The id of the copy in the queue.</param>
        /// <param name="TargetDomain">The domain of the recipients.</param>
        /// <param name="Recipients">The recipients.</param>
        /// <param name="OriginalRecipient">The Original-Recipient header field the copy begins with (RFC 8098 §2.3), with its CRLF; null for none.</param>
        /// <param name="StampedRaw">The message with its trace fields, as text.</param>
        /// <param name="StampedBytes">The message with its trace fields, as the octets that arrived.</param>
        private QueuedMail QueuedCopy(String    Id,
                                      String    TargetDomain,
                                      String[]  Recipients,
                                      String?   OriginalRecipient,
                                      String    StampedRaw,
                                      Byte[]    StampedBytes)

            => new () {
                   Id             = Id,
                   EnvelopeFrom   = _mailFrom ?? "",
                   EnvelopeTo     = Recipients,
                   MessageContent = (OriginalRecipient ?? "") + StampedRaw,
                   MessageOctets  = OriginalRecipient is null ? StampedBytes : [ .. Encoding.UTF8.GetBytes(OriginalRecipient), .. StampedBytes ],
                   TargetDomain   = TargetDomain,
                   QueuedAt       = Timestamp.Now,
                   NextRetry      = Timestamp.Now,
                   Priority       = _mtPriority ?? MtPriority.Default,  // carry MT-PRIORITY (RFC 6710 §4.2) onto the relay

                   // REQUIRETLS (RFC 8689 §5) travels with the message, or the next hop is
                   // free to deliver it without TLS.
                   RequireTls     = _requireTls,

                   // RFC 6531 §3.6: what the client said the message is.
                   SmtpUtf8       = _smtpUtf8,

                   // RFC 3461 §5.2.1: ENVID and RET "MUST also appear on the MAIL command with
                   // which the message is relayed", NOTIFY and ORCPT on each relayed RCPT.
                   EnvId          = _dsnEnvId,
                   Ret            = _dsnRet,
                   RecipientDsns  = [ .. _recipientDsns.Where(r => Recipients.Contains(r.Recipient)) ],
                   Notify         = _recipientDsns.Where (r => Recipients.Contains(r.Recipient)).
                                                   Aggregate(DsnNotify.Never, (all, r) => all | (r.Notify ?? DsnNotify.Never))
               };


        /// <summary>
        /// The Original-Recipient header field (RFC 8098 §2.3) for a local recipient, from the
        /// ORCPT its RCPT carried - "Original-Recipient" ":" address-type ";" generic-address,
        /// the address xtext-decoded (RFC 3461 §4) - with its CRLF; null when it had no ORCPT,
        /// or one that no header field can carry.
        /// </summary>
        private String? OriginalRecipientField(String Recipient)
        {

            if (_recipientDsns.FirstOrDefault(dsn => dsn.Recipient == Recipient)?.OriginalRecipient is not { } orcpt)
                return null;

            var semicolon = orcpt.IndexOf(';');

            if (semicolon <= 0)
                return null;

            var addressType  = orcpt[..semicolon].Trim();

            // RFC 6533 §5: "a delivery agent writing a UTF-8 header message in native format SHOULD
            // convert the utf-8-addr-xtext or the utf-8-addr-unitext form of a UTF-8 address type in
            // the ORCPT parameter to the corresponding utf-8-address form".
            var address      = DsnParser.OriginalAddressOf(orcpt, _smtpUtf8);

            // xtext carries any octet: a CR LF in it would end the field and begin one the client chose.
            if (address.Length == 0 || address.Any(Char.IsControl))
                return null;

            // An ORCPT that is the recipient's own address - Postfix, and Hermod's own client, send
            // one with every RCPT - names no other original address: the field would say what
            // Final-Recipient says. Writing it would put each such recipient in a group of its own,
            // a copy per recipient of every message to several.
            if (addressType.Equals("rfc822", StringComparison.OrdinalIgnoreCase) &&
                SameMailbox(address, Recipient))
                return null;

            return $"Original-Recipient: {addressType};{address}\r\n";

        }


        /// <summary>
        /// Whether two addr-specs name the same mailbox: the local-part as it is, as RFC 5321
        /// §2.4 has it ("MUST be treated as case sensitive"), the domain without case.
        /// </summary>
        private static Boolean SameMailbox(String Address, String Recipient)
        {

            var a = Address.  Trim().TrimStart('<').TrimEnd('>');
            var r = Recipient.Trim().TrimStart('<').TrimEnd('>');

            var atA = a.LastIndexOf('@');
            var atR = r.LastIndexOf('@');

            return atA > 0 && atR > 0 &&
                   a[..atA].Equals(r[..atR], StringComparison.Ordinal) &&
                   a[(atA + 1)..].Equals(r[(atR + 1)..], StringComparison.OrdinalIgnoreCase);

        }


        /// <summary>
        /// Whether the sender's SPF record disowns the client - "-all" - and the author did not sign
        /// the message: what refuses a message whatever its DMARC policy is (RFC 7208 §8.4).
        /// </summary>
        private Boolean DisownedBySpf(DnsVerificationResult Verification)

            => config.VerifySpf &&
               Verification.Spf == SPFResult.Fail &&
              !Verification.DkimAligned;

        /// <summary>
        /// Build an "Authentication-Results:" header for this hop (RFC 8601) from the
        /// SPF/DKIM/DMARC verification results. Returned terminated with CRLF.
        /// </summary>
        /// <param name="senderDomain">The domain SPF checked: the reverse-path's, or the HELO identity's.</param>
        /// <param name="spfOnMailFrom">Whether SPF checked the reverse-path - or, as for a null one, the HELO identity.</param>
        private String BuildAuthenticationResultsHeader(DnsVerificationResult v, String senderDomain, Boolean spfOnMailFrom, String? fromDomain)
        {

            static String Spf(SPFResult r) => r switch {
                SPFResult.Pass      => "pass",
                SPFResult.Fail      => "fail",
                SPFResult.SoftFail  => "softfail",
                SPFResult.Neutral   => "neutral",
                SPFResult.TempError => "temperror",
                SPFResult.PermError => "permerror",
                _                   => "none"
            };

            static String Dkim(DkimResult r) => r switch {
                DkimResult.Pass      => "pass",
                DkimResult.Fail      => "fail",
                DkimResult.TempError => "temperror",
                DkimResult.PermError => "permerror",
                _                    => "none"
            };

            static String Dmarc(DmarcResult r) => r switch {
                DmarcResult.Pass      => "pass",
                DmarcResult.Fail      => "fail",
                DmarcResult.TempError => "temperror",
                DmarcResult.PermError => "permerror",
                _                     => "none"
            };

            static String Arc(ArcResult r) => r switch {
                ArcResult.Pass => "pass",
                ArcResult.Fail => "fail",
                _              => "none"
            };

            // The identity SPF checked (RFC 8601 §2.7.2: "either "mailfrom" or "helo""): the
            // reverse-path, or for a null one the HELO identity (RFC 7208 §2.4) - "<>" names
            // nothing a filter could align, and is no pvalue. A HELO that is no domain name,
            // an address literal, gave SPF nothing to check, and the result names nothing.
            //
            // §2.7.2: "If the retrieved sender policies used to evaluate SPF do not contain explicit
            // provisions for authenticating the local-part ... the "pvalue" reported along with
            // results for this mechanism SHOULD NOT include the local-part or the following "@"
            // character" - SPF authenticates the domain of the reverse-path, not its local-part.
            //
            // An identity that is no domain-name - the address literal of a reverse-path - is
            // no pvalue (RFC 8601 §2.2), and its propspec is left out.
            var spfDomain    = AuthenticationResultsFields.DomainPvalue(senderDomain);
            var spfIdentity  = spfDomain is null             ? ""
                             : spfOnMailFrom                 ? $" smtp.mailfrom={spfDomain}"
                             : $" smtp.helo={spfDomain}";
            var dmarcComment = v.DmarcPolicy is not null ? $" (p={v.DmarcPolicy})" : "";
            // policy.dmarc is "The evaluated DMARC policy applied / to be applied after policy options have
            // been processed" (RFC 9989 §9.1): of p=, sp= and np= the one of this message, as t= leaves it.
            var dmarcPolicy  = v.DmarcPolicy is "none" or "quarantine" or "reject" ? $" policy.dmarc={v.DmarcPolicy}" : "";
            // header.from is the domain of the author (RFC 7489 §6.6.1, RFC 8601 §2.7.2) - none
            // where From: names none DMARC could evaluate, not the envelope's in its place.
            // An address literal of From: is no pvalue either.
            var headerFrom   = AuthenticationResultsFields.DomainPvalue(fromDomain) is { } authorDomain ? $" header.from={authorDomain}" : "";

            // header.d is only meaningful when a signature was actually evaluated - and only a
            // d= that is a domain-name (RFC 6376 §3.5) is one: a tag value may hold white space,
            // "(" and DQUOTE (§3.2), which would end the propspec, or begin a comment or a
            // quoted-string, and write what follows into the field as the signer chose it.
            var dkimClause   = AuthenticationResultsFields.DomainPvalue(v.DkimDomain) is { } signingDomain
                                   ? $"dkim={Dkim(v.Dkim)} header.d={signingDomain}"
                                   : $"dkim={Dkim(v.Dkim)}";

            // A method switched off in the configuration was not run, so it has no result to
            // report; "none" would claim it was run and found nothing (RFC 8601 §2.7).
            var clauses = new List<String>();

            if (config.VerifySpf)
                clauses.Add($"spf={Spf(v.Spf)}{spfIdentity}");

            // The HELO identity, checked beside the reverse-path (RFC 7208 §2.3) - a result of
            // its own, "helo" its ptype (RFC 8601 §2.7.2).
            if (config.VerifySpf && v.HeloSpfDomain is not null)
                clauses.Add($"spf={Spf(v.HeloSpf)}" + (AuthenticationResultsFields.DomainPvalue(v.HeloSpfDomain) is { } heloDomain ? $" smtp.helo={heloDomain}" : ""));

            // RFC 8601 §2.7.1: "The ability to report different DKIM results for a message with
            // multiple signatures is described in [RFC6008]": one result for each, the one named
            // above first, and header.b to tell them apart - RFC 6008 §4, "at least the first eight
            // characters of the digital signature", more where two of them begin the same.
            if (config.VerifyDkim)
            {
                if (v.DkimSignatures is { Count: > 1 } signatures)
                    clauses.AddRange(signatures.OrderBy(signature => signature.Result == v.Dkim && signature.Domain == v.DkimDomain ? 0 : 1).
                                                Select (signature => $"dkim={Dkim(signature.Result)}" +
                                                                     (AuthenticationResultsFields.DomainPvalue(signature.Domain) is { } signer
                                                                          ? $" header.d={signer}"
                                                                          : "") +
                                                                     (AuthenticationResultsFields.SignaturePvalue(signature, signatures) is { } value
                                                                          ? $" header.b={value}"
                                                                          : "")));
                else
                    clauses.Add(dkimClause);
            }

            if (config.VerifyDmarc)
                clauses.Add($"dmarc={Dmarc(v.Dmarc)}{headerFrom}{dmarcPolicy}{dmarcComment}");

            // arc= reflects the received-chain validation status (RFC 8617 §4.1.1); omitted
            // when the message carries no ARC headers.
            if (v.Arc != ArcResult.None)
                clauses.Add($"arc={Arc(v.Arc)}");

            // No method at all is the "none" form of RFC 8601 §2.2.
            return clauses.Count == 0
                       ? $"Authentication-Results: {TraceName}; none\r\n"
                       : $"Authentication-Results: {TraceName};\r\n\t" + String.Join(";\r\n\t", clauses) + "\r\n";

        }

        /// <summary>
        /// Build a "Received:" trace header for this hop (RFC 5321 §4.4).
        /// The header is returned terminated with CRLF, ready to be prepended to the message.
        /// </summary>
        private async Task<String> BuildReceivedHeaderAsync(CancellationToken ct)
        {

            // from-clause: HELO name + (reverse-DNS or "unknown") + [address-literal]
            // RFC 5321 §4.4: TCP-info = address-literal / ( Domain FWS address-literal ). The PTR
            // record is written by whoever owns the address, and a DNS label may hold any octet
            // (RFC 2181 §11) - a CR LF in it would make a header field of its own. A reverse name
            // that is no Domain is no name of the client's here: "unknown", as without one.
            var reverseName  = await dnsVerifier.ReverseLookupAsync(_clientIp, ct);
            var reverseDns   = reverseName is not null && Domain.IsMatch(reverseName)
                                   ? reverseName
                                   : "unknown";
            // Without the zone of a link-local address, "fe80::1%3": RFC 5321 §4.1.3 has none in an
            // address literal, and the number is one of an interface of this host.
            var addrLiteral  = _clientIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                                   ? $"[IPv6:{AddressLiteralText(_clientIp)}]"
                                   : $"[{_clientIp}]";
            // RFC 5321 §4.4: Extended-Domain = Domain / ( Domain FWS "(" TCP-info ")" ) /
            // ( address-literal FWS "(" TCP-info ")" ), and TCP-info is "Information derived by
            // server from TCP connection not client EHLO". A name that is no Domain - "DESKTOP_7"
            // - is not the From-domain; the address of the connection is, and the name a comment.
            var fromClause   = IsExtendedDomain(_heloHostname)
                                   ? $"from {_heloHostname} ({reverseDns} {addrLiteral})"
                                   : $"from {addrLiteral} ({reverseDns} {addrLiteral})" + (_heloHostname.Length > 0 ? $" (helo={_heloHostname})" : "");

            // with-clause: RFC 3848 protocol name (HELO=SMTP, EHLO=ESMTP + S for TLS + A for AUTH).
            // RFC 6531 §3.7.3: "The protocol value of the 'WITH' clause when this extension is used
            // is one of the SMTPUTF8 values" - UTF8SMTP, UTF8SMTPS, UTF8SMTPA, UTF8SMTPSA (§4.3).
            var protocol     = !_extendedSmtp
                                   ? "SMTP"
                                   : (_smtpUtf8 ? "UTF8SMTP" : "ESMTP") + (_tlsActive ? "S" : "") + (_authManager.IsAuthenticated ? "A" : "");

            var id           = UUIDv7.Generate().ToString("N")[..12].ToUpperInvariant();
            var timestamp    = DateTimeOffset.UtcNow.ToString("ddd, dd MMM yyyy HH:mm:ss +0000",
                                                              System.Globalization.CultureInfo.InvariantCulture);

            // for-clause only for a single recipient (RFC 5321 §4.4: omit to avoid disclosing the list).
            // Without SMTPUTF8 it is in ASCII as given - but "postmaster" has got this server's name,
            // and that may be configured in U-labels (RFC 6531 §3.7.3, as for TraceName).
            var forClause    = _rcptTo.Count == 1
                                   ? $"\r\n\tfor <{(_smtpUtf8 ? _rcptTo[0] : ArfReport.AsciiMailbox(_rcptTo[0]))}>"
                                   : "";

            // RFC 6710 §4.1: the MTA "SHOULD include the "PRIORITY" clause" - Pri = CFWS "PRIORITY"
            // FWS priority-value (§7), one of the Additional-Registered-Clauses after For (RFC 5321
            // §4.4). It records the MT-PRIORITY of MAIL (§10), so only when MAIL had one - as this
            // server determined it, which is the priority it relays with (§4.2).
            var priorityClause = _mtPriority is { } priority ? $"\r\n\tPRIORITY {MtPriority.Format(priority)}" : "";

            // RFC 8314 §4.3: "This clause SHOULD be included whenever a Submission server generates a
            // Received header field for a message received via TLS. The value included in this
            // additional clause SHOULD be the registered ciphersuite name" - which are the names
            // .NET has for them: tls-cipher-clause = CFWS "tls" FWS tls-cipher.
            var tlsClause    = _stream is SslStream tls && Enum.IsDefined(tls.NegotiatedCipherSuite)
                                   ? $"\r\n\ttls {tls.NegotiatedCipherSuite}"
                                   : "";

            return $"Received: {fromClause}\r\n" +
                   $"\tby {TraceName} (AchimSMTP) with {protocol} id {id}{forClause}{priorityClause}{tlsClause};\r\n" +
                   $"\t{timestamp}\r\n";

        }


        private void LogVerificationResult(DnsVerificationResult v)
        {

            var spfIcon   = v.Spf   == SPFResult.  Pass ? "✓" : v.Spf   == SPFResult.  Fail ? "✗" : "?";
            var dkimIcon  = v.Dkim  == DkimResult. Pass ? "✓" : v.Dkim  == DkimResult. Fail ? "✗" : "?";
            var dmarcIcon = v.Dmarc == DmarcResult.Pass ? "✓" : v.Dmarc == DmarcResult.Fail ? "✗" : "?";

            logger.Log(LogLevel.Info, $"Verification: SPF={spfIcon}{v.Spf} DKIM={dkimIcon}{v.Dkim} DMARC={dmarcIcon}{v.Dmarc}" +
                                      (v.HeloSpfDomain is not null ? $" SPF(HELO {v.HeloSpfDomain})={v.HeloSpf}" : ""));

            if (v.MxRecords.Length > 0)
                logger.Log(LogLevel.Debug, $"MX Records: {string.Join(", ", v.MxRecords)}");

        }

        // The domain after the local part - which, quoted, may hold an "@" of its own (RFC 5321
        // §4.1.2: "within a quoted string, any ASCII graphic or space is permitted").
        private static String ExtractDomain(String email)
            => SmtpPath.DomainOf(email);

        /// <summary>
        /// Whether this server takes the message as the Message Submission Agent (RFC 6409): from
        /// a client signed in, relayed or delivered by the server itself. A message handed to an
        /// <see cref="IMailSubmission"/> application is the application's to complete.
        /// </summary>
        private Boolean ActsAsSubmissionAgent
            => _authManager.IsAuthenticated && mailSubmission is null;

        /// <summary>
        /// Whether a domain is fully qualified (RFC 6409 §4.2): more than one label - or an
        /// address literal, which names its host completely.
        /// </summary>
        private static Boolean IsFullyQualified(String Domain)
            => Domain.StartsWith('[') && Domain.EndsWith(']') ||
               Domain.TrimEnd('.').Contains('.') && !Domain.StartsWith('.');

        /// <summary>
        /// Why the client may not send as these addresses, or null: they are all its account's,
        /// there is no <see cref="ISenderValidator"/>, or the message is not this server's to take
        /// as the submission agent.
        /// </summary>
        private async Task<SMTPRefusal?> SenderRefusalAsync(IReadOnlyList<String>  Addresses,
                                                            CancellationToken      CancellationToken)
        {

            if (senderValidator is null || !ActsAsSubmissionAgent)
                return null;

            var user = _authManager.AuthenticatedUser ?? "";

            foreach (var address in Addresses)
            {

                SenderCheck check;

                try
                {
                    check = await senderValidator.CheckAsync(user, address, CancellationToken);
                }
                catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    logger.Log(LogLevel.Error, $"Sender check for {user} as {address} failed: {ex.Message}");
                    check = SenderCheck.TryLater;
                }

                switch (check)
                {

                    case SenderCheck.Accept:
                        break;

                    case SenderCheck.TryLater:
                        return new SMTPRefusal(451, "4.3.0 Sender cannot be checked right now, try again later");

                    default:
                        logger.Log(LogLevel.Warning, $"{user} may not send as {address} (from {_clientIp}); refused");
                        return new SMTPRefusal(550, $"5.7.1 <{address}>: Sender address rejected: not one of the account you signed in with");

                }

            }

            return null;

        }

        private static String[] FieldValues(EMailMessage Message, String Name)
            => [ .. Message.Headers.Where (header => header.Key.Equals(Name, StringComparison.OrdinalIgnoreCase)).
                                    Select(header => header.Value) ];

        /// <summary>
        /// Whether the message has a From field whose every address is a mailbox at a fully
        /// qualified domain (RFC 5322 §3.6, §3.4.1; RFC 6409 §4.2).
        /// </summary>
        private static Boolean HasFullyQualifiedAuthor(EMailMessage Message)
        {

            var fields = Message.Headers.Where(header => header.Key.Equals("From", StringComparison.OrdinalIgnoreCase)).ToArray();
            if (fields.Length == 0)
                return false;

            var addresses = fields.SelectMany(field => MailAddressParser.ParseAddressList(field.Value)).ToArray();

            return addresses.Length > 0 &&
                   addresses.All(address => address.LastIndexOf('@') is var at and > 0 && IsFullyQualified(address[(at + 1)..]));

        }

        /// <summary>
        /// Whether the message names at most one author: no more than one From: field, and no
        /// more than one address in it.
        /// </summary>
        private static Boolean HasOneAuthorAtMost(EMailMessage Message)
        {

            var fields = Message.Headers.Where(header => header.Key.Equals("From", StringComparison.OrdinalIgnoreCase)).ToArray();

            return fields.Length == 0 ||
                   fields.Length == 1 && MailAddressParser.ParseAddressList(fields[0].Value).Count <= 1;

        }

        /// <summary>
        /// Whether a HELO/EHLO argument is a domain name - not an address literal, not a bare word.
        /// </summary>
        private static Boolean IsDomainName(String? Hostname)

            => Hostname is not null &&
               !System.Net.IPAddress.TryParse(Hostname.Trim('[', ']'), out _) &&
               System.Text.RegularExpressions.Regex.IsMatch(Hostname.TrimEnd('.'), @"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,61}[A-Za-z0-9]$");

        /// <summary>
        /// Whether a HELO/EHLO argument is a name or an address literal (RFC 5321 §4.1.1.1:
        /// ehlo = "EHLO" SP ( Domain / address-literal ) CRLF): one token of letters, digits,
        /// hyphens and dots - with the underscores and the final dot of names in the wild,
        /// "DESKTOP_7", "mail.example." - or an address literal as the grammar of §4.1.3 has it.
        /// What is in brackets claims to be an address, and is none unless it is one: "[999.1.1.1]",
        /// "[1.2.3]", "[foo]", "[IPv6:1::2::3]" name no host, and "[X-tag:something]" has a tag
        /// that is no Standardized-tag - one that "MUST be specified in a Standards-Track RFC and
        /// registered with IANA" (§4.1.3), as none but "IPv6" is.
        /// </summary>
        private static Boolean IsHeloArgument(String Argument)

            => Argument.StartsWith('[')
                   ? AddressLiteral.IsValid(Argument)
                   : HeloName.IsMatch(Argument) &&
                     // RFC 1035 §2.3.4: "labels 63 octets or less" - a name with a longer one
                     // is no host's (RFC 5321 §2.3.5), and no domain of the Received field.
                     Argument.TrimEnd('.').Split('.').All(label => label.Length <= SmtpPath.MaxLabelOctets);

        private static readonly Regex HeloName         = new (@"^[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?\.?$", RegexOptions.CultureInvariant);

        /// <summary>
        /// RFC 5321 §4.4: what the From-domain of a Received field may be - a Domain (§4.1.2:
        /// Domain = sub-domain *("." sub-domain), sub-domain = Let-dig [Ldh-str]) or an address
        /// literal (§4.1.3), as its grammar has them.
        /// </summary>
        private static Boolean IsExtendedDomain(String Name)

            => Name.StartsWith('[')
                   ? AddressLiteral.IsValid(Name)
                   : Domain.IsMatch(Name);

        /// <summary>
        /// RFC 5321 §4.1.2: Domain = sub-domain *("." sub-domain), sub-domain = Let-dig [Ldh-str] -
        /// the name in the TCP-info of a Received field (§4.4). Anchored with
        /// "\z", not "$": a name of the DNS may end in a line feed, which "$" lets by.
        /// </summary>
        private static readonly Regex Domain           = new (@"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\z", RegexOptions.CultureInvariant);

        /// <summary>
        /// The octets of a message without the Return-Path fields of its header section - the
        /// octets as they are, the fields as they are, but for those. Also for the final delivery
        /// of a queued message (LocalDelivery), and for a message that is sent (MailSender).
        /// </summary>
        internal static Byte[] WithoutReturnPath(Byte[] Message)
        {

            var text      = Encoding.Latin1.GetString(Message);
            var without   = WithoutReturnPath(text);

            return ReferenceEquals(text, without)
                       ? Message
                       : Encoding.Latin1.GetBytes(without);

        }

        /// <summary>
        /// A message without the Return-Path fields of its header section, and the message itself when
        /// it has none.
        /// </summary>
        internal static String WithoutReturnPath(String Message)
        {

            var text      = Message;
            var headerEnd = text.StartsWith("\r\n", StringComparison.Ordinal) ? 0 : text.IndexOf("\r\n\r\n", StringComparison.Ordinal);

            if (headerEnd <= 0 || text.IndexOf("Return-Path", 0, headerEnd, StringComparison.OrdinalIgnoreCase) < 0)
                return text;

            var kept      = new StringBuilder();
            var dropping  = false;

            foreach (var line in text[..(headerEnd + 2)].Split("\r\n")[..^1])
            {

                // A line that begins with white space continues the field before it (RFC 5322 §2.2.3).
                if (line.Length == 0 || line[0] is not (' ' or '\t'))
                {
                    var colon = line.IndexOf(':');
                    dropping  = colon > 0 && line[..colon].TrimEnd().Equals("Return-Path", StringComparison.OrdinalIgnoreCase);
                }

                if (!dropping)
                    kept.Append(line).Append("\r\n");

            }

            return kept + text[(headerEnd + 2)..];

        }

        /// <summary>
        /// RFC 5321 §4.5.1: "Any system that includes an SMTP server supporting mail relaying or
        /// delivery MUST support the reserved mailbox "postmaster" as a case-insensitive local
        /// name". "RCPT TO:&lt;Postmaster&gt;" is taken for postmaster@ this server's own name, and
        /// stored for that address (above): written out - in any case, in any quoted form, the name
        /// in U-labels or A-labels -, it is the same postmaster, this server's, not a relay
        /// recipient to be refused, or queued to be relayed to this server. Other mailboxes at the
        /// server's name are local only when the name is one of the local domains.
        /// </summary>
        private Boolean IsPostmasterOfThisServer(String Recipient, String Domain)

            => IsPostmaster(Recipient) &&
               Idna.SameDomain(Domain, config.Hostname);

        /// <summary>
        /// RFC 1123 §5.2.17: "An SMTP MUST accept and recognize a domain literal for any of its
        /// own IP addresses" - and RFC 5321 §4.1.3 keeps the literal for just that case, a host the
        /// domain name system does not reach: "To bypass this barrier, a special literal form of
        /// the address is allowed as an alternative to a domain name". Mail to one of this
        /// server's own addresses is this server's, the postmaster's above all: not a relay
        /// recipient - refused without authentication, or queued to be sent back to this server.
        /// </summary>
        private Boolean IsOwnAddressLiteral(String Domain)

            => AddressLiteral.TryParse(Domain, out var address) &&
               IsOwnAddress(address, _serverIp, config.ListenAddresses);

        /// <summary>
        /// Whether an address is one of this server's own: the one the connection came in on, or
        /// one it is configured to listen on - but for the wildcards, which name no host. An IPv4
        /// address and the same one mapped into IPv6 - "::ffff:192.0.2.1", as a dual-mode socket
        /// sees an IPv4 client - are one address; so are an IPv6 address with a scope and without.
        /// </summary>
        /// <param name="Address">The address a domain literal names.</param>
        /// <param name="ServerAddress">The address the client reached the server on, if known.</param>
        /// <param name="ListenAddresses">The addresses the server is configured to listen on.</param>
        internal static Boolean IsOwnAddress(System.Net.IPAddress               Address,
                                             System.Net.IPAddress?              ServerAddress,
                                             IEnumerable<System.Net.IPAddress>  ListenAddresses)
        {

            var address = Plain(Address);

            if (address.Equals(System.Net.IPAddress.Any) || address.Equals(System.Net.IPAddress.IPv6Any))
                return false;

            return (ServerAddress is not null && Plain(ServerAddress).Equals(address)) ||
                   ListenAddresses.Any(listening => Plain(listening).Equals(address));

        }

        /// <summary>
        /// The address as it goes into an address literal: with no zone (RFC 5321 §4.1.3).
        /// </summary>
        internal static String AddressLiteralText(System.Net.IPAddress Address)
            => new System.Net.IPAddress(Address.GetAddressBytes()).ToString();

        internal static System.Net.IPAddress Plain(System.Net.IPAddress Address)

            => Address.IsIPv4MappedToIPv6
                   ? Address.MapToIPv4()
                   : new System.Net.IPAddress(Address.GetAddressBytes());

        // "postmaster@" any domain: the local part is compared without regard to case (RFC 5321
        // §4.5.1, "a case-insensitive local name"), and as the name it is, in whatever quoted
        // form it comes (§4.1.2: "all quoted forms MUST be treated as equivalent") -
        // "postmaster"@ and "post\master"@ are the postmaster too, "post master"@ is not.
        private static Boolean IsPostmaster(String address)
            => SmtpPath.DomainOf(address).Length > 0 &&
               SmtpPath.UnquotedLocalPartOf(address).Equals("postmaster", StringComparison.OrdinalIgnoreCase);

        // The header block of a message (everything up to the first empty line), used for the
        // headers-only body of a DMARC forensic (ARF) report - the octets that arrived, not the
        // text made of them, which has U+FFFD for what is no UTF-8.
        private static Byte[] ExtractHeaderBlock(Byte[] message)

            // A message that begins with the empty line has no header fields (RFC 5322 §2.1).
            => message.AsSpan().StartsWith("\r\n"u8) || message.AsSpan().StartsWith("\n"u8)
                   ? []
                   : MessageOctets.Header(message).ToArray();

        /// <summary>
        /// RSET aborts the mail transaction only - sender, recipients and mail data
        /// (RFC 5321 §4.1.1.5). A completed AUTH lasts for the session (RFC 4954 §4), so
        /// it is kept: resetting it made an authenticated submission client's next DATA
        /// a 530 and its relay RCPTs a 550. An AUTH exchange in progress never sees RSET,
        /// its lines are SASL responses (cancelled by "*").
        ///
        /// It "has no effect" when it is issued "before EHLO is issued in the session", and behind
        /// STARTTLS the session is there again (RFC 3207 §4.2): it does not stand in for the EHLO
        /// without which there is no transaction (§4.1.1.1).
        /// </summary>
        private async Task HandleRsetAsync()
        {

            if (_state >= SMTPSessionState.Greeted)
                ResetTransaction();

            await SendResponseAsync(250, "2.0.0 OK");
        }

        private void ResetTransaction()
        {
            _mailFrom        = null;
            _dsnEnvId        = null;
            _dsnRet          = null;
            _mtPriority      = null;
            _requireTls      = false;
            _smtpUtf8        = false;
            _inBdatSequence  = false;
            _state           = SMTPSessionState.Greeted;
            _rcptTo.       Clear();
            _localRcptTo.  Clear();
            _remoteRcptTo. Clear();
            _recipientDsns.Clear();
            _bdatBuffer.   SetLength(0);
        }

        /// <summary>
        /// The name the server gives itself in its replies, and in what it writes into a message
        /// that may go to a server without SMTPUTF8: a Message-ID, a failure report. RFC 6531
        /// §3.7.1: in the greeting and the reply to EHLO "they MUST be in the form of LDH labels or
        /// A-labels" - a server named in U-labels says its A-labels.
        /// </summary>
        private String ServerName
            => Idna.ToAscii(config.Hostname);

        /// <summary>
        /// The name the server gives itself in the trace fields it adds to a message - Received and
        /// Authentication-Results: its A-labels (S-36), and its U-labels for a message transmitted
        /// with SMTPUTF8. RFC 6531 §3.7.3: "When an SMTPUTF8-aware SMTP server adds a trace field to
        /// a message that was or will be transmitted with the SMTPUTF8 parameter included in the
        /// MAIL commands, that server SHOULD use the U-label form for internationalized domain
        /// names in the new trace field"; without it, "trace field values must conform to RFC 5321".
        /// </summary>
        private String TraceName
            => _smtpUtf8
                   ? Idna.ToUnicode(ServerName)
                   : ServerName;

        private async Task HandleQuitAsync()
        {
            await SendResponseAsync(221, $"2.0.0 {ServerName} closing connection");
            _state      = SMTPSessionState.Quit;
            _clientQuit = true;
        }

        /// <summary>
        /// Send one reply line. Once ENHANCEDSTATUSCODES is advertised, RFC 2034 §4 wants "the
        /// text part of all 2xx, 4xx, and 5xx SMTP responses other than the initial greeting and
        /// any response to HELO or EHLO" to begin with a status code (RFC 3463) of the same class:
        /// so every message passed here starts with one, except for those three and for 3xx.
        /// </summary>
        private async Task SendResponseAsync(int code, string message, bool multiline = false)
        {
            var separator = multiline ? '-' : ' ';
            var response = $"{code}{separator}{TextString(message)}";
            logger.Log(LogLevel.Debug, $"S: {response}");
            await _writer.WriteLineAsync(response);
        }

        /// <summary>
        /// The text of a reply with a "?" in the place of every character that is none of a reply's:
        /// RFC 5321 §4.2 has textstring = 1*(%d09 / %d32-126). A reply that says what is wrong with a
        /// command repeats a piece of it, and so whatever octets the client had put there. With
        /// SMTPUTF8 as well, RFC 6531 §3.7.4.2: "SMTPUTF8-aware SMTP servers MUST NOT include
        /// non-ASCII characters in replies except in the limited cases specifically permitted in this
        /// section" - a 251 or 551, and a VRFY or EXPN with SMTPUTF8, none of which is answered here.
        /// </summary>
        private static String TextString(String Text)

            => Text.Any(character => character is not ('\t' or >= ' ' and <= '~'))
                   ? String.Concat(Text.EnumerateRunes().Select(rune => rune.Value is '\t' or >= ' ' and <= '~' ? (Char) rune.Value : '?'))
                   : Text;

        private async Task<SMTPLine?> ReadLineAsync(Int32 maxLength, CancellationToken ct)
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            try
            {
                cts.CancelAfter(config.SessionTimeout);
                return await _reader.ReadLineAsync(maxLength, cts.Token);
            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested && !ct.IsCancellationRequested)
            {
                await SayTimeoutAsync();
                return null;
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// The client was idle past <see cref="SMTPServerConfig.SessionTimeout"/> (RFC 5321
        /// §4.5.3.2), waiting for a command, a data line or a chunk. §3.8 allows closing without
        /// a word after such a timeout; saying "421" first, as §3.8 has it for a server that must
        /// end the session (and as Postfix does), tells the client that the server gave up rather
        /// than that the network broke. Best effort: a client that is gone does not hear it.
        /// </summary>
        private async Task SayTimeoutAsync()
        {

            _timedOut = true;

            try
            {
                await SendResponseAsync(421, $"4.4.2 {ServerName} Error: timeout exceeded, closing connection");
            }
            catch
            {
                // the client is gone as well
            }

        }

        private static readonly UTF8Encoding StrictUtf8 = new (encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

        /// <summary>
        /// Re-decode a line read as Latin1 (one char per octet) as UTF-8. An all-ASCII line is
        /// returned as it is; false when the octets are not valid UTF-8.
        /// </summary>
        private static Boolean TryDecodeUtf8(String latin1, out String decoded)
        {

            decoded = latin1;

            if (latin1.All(Char.IsAscii))
                return true;

            try
            {
                decoded = StrictUtf8.GetString(Encoding.Latin1.GetBytes(latin1));
                return true;
            }
            catch (DecoderFallbackException)
            {
                return false;
            }

        }

        // RFC 5321 §4.5.3.1.2: a domain name or number of 255 octets at most.
        private const Int32 MaxDomainOctets = 255;

        private static (String Command, String Args) ParseCommand(String line)
        {

            // RFC 5321 §4.1.1: "In the interest of improved interoperability, SMTP receivers SHOULD
            // tolerate trailing white space before the terminating <CRLF>" - SP and HTAB.
            line = line.TrimEnd(' ', '\t');

            var spaceIndex = line.IndexOf(' ');
            if (spaceIndex < 0)
                return (line, "");
            return (line[..spaceIndex], line[(spaceIndex + 1)..]);
        }

        /// <summary>
        /// The argument rules of the RFC 5321 §4.1.1 grammar that the handlers do not check
        /// themselves, as the text of a 501 - or null when the arguments fit. The command is
        /// then not executed: a refused "DATA please" opens no DATA phase, a refused
        /// "STARTTLS now" starts no TLS, a refused "EHLO" greets nobody.
        /// </summary>
        private static String? ArgumentSyntaxError(String command, String args)

            => command.ToUpperInvariant() switch {

                   // §4.1.1.1: ehlo = "EHLO" SP ( Domain / address-literal ) CRLF,
                   //           helo = "HELO" SP Domain CRLF. Unprefixed: RFC 2034 §4 leaves
                   //           enhanced status codes out of the replies to HELO and EHLO.
                   "EHLO"     when args.Trim().Length == 0  => "Syntax: EHLO hostname",
                   "HELO"     when args.Trim().Length == 0  => "Syntax: HELO hostname",

                   // §4.5.3.1.2: "The maximum total length of a domain name or number is 255
                   // octets" - a longer argument is neither a Domain nor an address literal. The
                   // reply that greets it would repeat it on a line of more than 512 octets
                   // (§4.5.3.1.5), the Received field name it on one of more than 998 characters
                   // (RFC 5322 §2.1.1).
                   "EHLO" or
                   "HELO"     when Encoding.UTF8.GetByteCount(args.Trim()) > MaxDomainOctets
                                                            => $"Syntax: {command.ToUpperInvariant()} domain of {MaxDomainOctets} octets at most",

                   // The name goes into the Received field of every message of the session
                   // (§4.4), where white space, parentheses or a semicolon would be the field's
                   // own syntax: "EHLO a (b [203.0.113.5])" wrote a TCP-info of the client's in
                   // front of the server's. §4.1.4: "If the EHLO command is not acceptable to
                   // the SMTP server, 501, 500, 502, or 550 failure replies MUST be returned".
                   "EHLO" or
                   "HELO"     when !IsHeloArgument(args.Trim())
                                                            => $"Syntax: {command.ToUpperInvariant()} domain or address literal",

                   // §4.1.1.4: data = "DATA" CRLF; §4.1.1.5: rset = "RSET" CRLF;
                   // RFC 3207 §4: "STARTTLS" CRLF, "501 Syntax error (no parameters allowed)".
                   // QUIT with an argument still ends the session: refusing it would only keep
                   // open a connection both sides are done with.
                   // §4.1.1.6: vrfy = "VRFY" SP String CRLF - there is a string to verify.
                   "VRFY"     when args.Trim().Length == 0  => "5.5.4 Syntax: VRFY user",

                   "DATA"     when args.Length > 0          => "5.5.4 Syntax: DATA takes no parameters",
                   "RSET"     when args.Length > 0          => "5.5.4 Syntax: RSET takes no parameters",
                   "STARTTLS" when args.Length > 0          => "5.5.4 Syntax error (no parameters allowed)",

                   _                                        => null

               };

    }

}
