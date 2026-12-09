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

using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.ACME
{

    /// <summary>
    /// A client of the Automatic Certificate Management Environment (ACME,
    /// RFC 8555): orders certificates from Let's Encrypt or any other ACME
    /// certificate authority, proves control of their names through http-01,
    /// dns-01 or tls-alpn-01, and fetches them.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>The usual way.</b> <see cref="CreateAccountAsync"/> once - it finds
    /// the account of the key again where there is one - and then
    /// <see cref="ObtainCertificateAsync"/> with the names and the responders
    /// that can answer for them. Whoever wants a certificate kept and renewed
    /// without thinking about it takes <see cref="ACMECertificateManager"/>.
    /// </para>
    /// <para>
    /// <b>Every request is signed</b> with the account key, as a flattened JWS
    /// (RFC 7515) whose protected header names a nonce the server handed out
    /// and the URL it is sent to - so that nobody can replay it, nor send it
    /// somewhere else. Even reading an order or a certificate is such a signed
    /// POST ("POST-as-GET", RFC 8555 section 6.3). A nonce the server no
    /// longer likes (badNonce) is no failure: it comes with a new one, and the
    /// request is sent again.
    /// </para>
    /// <para>
    /// <b>The server's name is resolved with Hermod's own DNS client</b>, never
    /// with the resolver of the operating system (<see cref="NameResolution"/>):
    /// with the one given as <c>DNSClient</c>, or one that asks the name
    /// servers of the machine. No proxy is used, as the system's would say
    /// which one, and how its own name is looked up. A caller that gives its
    /// own <c>HTTPHandler</c> connects as that handler does.
    /// </para>
    /// <para>
    /// Thread-safe; one client may order several certificates at once.
    /// </para>
    /// </remarks>
    public sealed class ACMEClient : IDisposable
    {

        #region Data

        /// <summary>
        /// The directory of Let's Encrypt.
        /// </summary>
        public static readonly Uri  LetsEncrypt          = new ("https://acme-v02.api.letsencrypt.org/directory");

        /// <summary>
        /// The directory of Let's Encrypt's staging environment: certificates
        /// nobody trusts, with rate limits nobody reaches. For trying things.
        /// </summary>
        public static readonly Uri  LetsEncryptStaging   = new ("https://acme-staging-v02.api.letsencrypt.org/directory");

        /// <summary>
        /// How often a request is sent again after a badNonce.
        /// </summary>
        private const Int32         MaxBadNonceRetries   = 3;

        /// <summary>
        /// How often a request is sent again after a short Retry-After of a busy
        /// server (RFC 8555, section 6.6), before its refusal stands.
        /// </summary>
        private const Int32         MaxBusyRetries       = 3;

        private static readonly JsonSerializerSettings jsonSettings = new () {
                                                                          DateParseHandling  = DateParseHandling.None
                                                                      };

        private readonly HttpClient               httpClient;
        private readonly IDNSClient?              givenDNSClient;
        private readonly Lazy<DNSClient>?         machineDNSClient;
        private readonly ConcurrentQueue<String>  nonces          = new ();
        private readonly SemaphoreSlim            directoryLock   = new (1, 1);
        private volatile ACMEDirectory?           directory;
        private volatile Uri?                     accountURL;
        private volatile Uri?                     ordersURL;
        private volatile ACMEAccountKey           accountKey;

        #endregion

        #region Properties

        /// <summary>
        /// Where the directory of the ACME server is.
        /// </summary>
        public Uri             DirectoryURL    { get; }

        /// <summary>
        /// The DNS client the server's name is resolved with: the one given,
        /// or one of the client's own that asks the name servers of the machine,
        /// made when it is first needed. Null where an HTTP handler was given,
        /// which connects as it does.
        /// </summary>
        public IDNSClient?     DNSClient
            => givenDNSClient ?? machineDNSClient?.Value;

        /// <summary>
        /// The key every request is signed with: the one the client was made
        /// with, until <see cref="ChangeKeyAsync"/> rolls the account over to
        /// another one - or <see cref="CreateAccountAsync"/> opens the account
        /// with a key of another algorithm, because the server refused the
        /// first one's (RFC 8555, section 6.2). <see cref="OnAccountKeyChanged"/>
        /// says when.
        /// </summary>
        public ACMEAccountKey  AccountKey
            => accountKey;

        /// <summary>
        /// The URL of the account of the key, once it is known.
        /// </summary>
        public Uri?            AccountURL
            => accountURL;

        /// <summary>
        /// How long to wait between two looks at an order or an authorization
        /// that is not done yet, where the server does not say.
        /// </summary>
        public TimeSpan        PollInterval    { get; }

        /// <summary>
        /// How long to wait for an order or an authorization before giving up.
        /// </summary>
        public TimeSpan        PollTimeout     { get; }

        /// <summary>
        /// The clock of the waiting.
        /// </summary>
        public TimeProvider    TimeProvider    { get; }

        /// <summary>
        /// The languages the server's error messages are asked in, as an
        /// Accept-Language header (RFC 8555, section 6.1), or null for none.
        /// </summary>
        public String?         AcceptLanguage  { get; }

        /// <summary>
        /// How long to wait for the server's validation request to reach a
        /// responder that can tell (<see cref="IACMEChallengeResponder.AwaitValidationAsync"/>)
        /// before the authorization is polled all the same. Real time, not
        /// <see cref="TimeProvider"/>'s: it waits for something from outside.
        /// </summary>
        public TimeSpan        ValidationRequestTimeout    { get; }

        /// <summary>
        /// The longest Retry-After of a busy server - a 503, or a rateLimited
        /// problem - that is waited out, after which the request is sent again
        /// (RFC 8555, section 6.6); a longer one fails the request, with
        /// <see cref="ACMEException.RetryAfter"/>. 10 seconds by default; zero
        /// for never.
        /// </summary>
        public TimeSpan        MaxRetryAfterWait           { get; }

        /// <summary>
        /// Whether a profile the directory does not advertise may be asked for
        /// all the same - where one was agreed with the certificate authority
        /// out of band. No by default (draft-ietf-acme-profiles, section 4).
        /// </summary>
        public Boolean         AllowUnadvertisedProfiles   { get; }

        /// <summary>
        /// The User-Agent of every request: this software and the HTTP client
        /// below it, each with its version (RFC 8555, section 6.1).
        /// </summary>
        public static String   UserAgent { get; }
            = $"Hermod-ACME/{typeof(ACMEClient).Assembly.GetName().Version?.ToString(3) ?? "0.0.0"} .NET/{Environment.Version.ToString(3)}";

        #endregion

        #region Constructor(s)

        /// <summary>
        /// A client of the ACME server whose directory is at the given URL.
        /// </summary>
        /// <param name="DirectoryURL">Where its directory is, as <see cref="LetsEncrypt"/>.</param>
        /// <param name="AccountKey">The key of the account, as <see cref="ACMEAccountKey.LoadOrCreate"/> gives it.</param>
        /// <param name="HTTPHandler">How to send HTTP requests; a new handler by default. Not disposed by the client.</param>
        /// <param name="AccountURL">The URL of the account, if known already - it is found otherwise.</param>
        /// <param name="PollInterval">How long to wait between two looks at something not done yet; two seconds by default.</param>
        /// <param name="PollTimeout">How long to wait for it at all; three minutes by default.</param>
        /// <param name="TimeProvider">The clock of the waiting.</param>
        /// <param name="AcceptLanguage">The languages of the server's error messages, as an Accept-Language header; "en" by default, none when empty.</param>
        /// <param name="ValidationRequestTimeout">How long to wait for the server's validation request before polling all the same; 10 seconds by default.</param>
        /// <param name="AllowUnadvertisedProfiles">Whether a profile the directory does not advertise may be asked for, where one was agreed out of band.</param>
        /// <param name="MaxRetryAfterWait">The longest Retry-After of a busy server that is waited out before the request is sent again; 10 seconds by default, zero for never.</param>
        /// <param name="DNSClient">The DNS client the server's name is resolved with; by default one that asks the name servers of the machine - never the resolver of the operating system. Not disposed by the client. Not together with an HTTP handler, which connects by itself.</param>
        public ACMEClient(Uri                  DirectoryURL,
                          ACMEAccountKey       AccountKey,
                          HttpMessageHandler?  HTTPHandler                 = null,
                          Uri?                 AccountURL                  = null,
                          TimeSpan?            PollInterval                = null,
                          TimeSpan?            PollTimeout                 = null,
                          TimeProvider?        TimeProvider                = null,
                          String?              AcceptLanguage              = "en",
                          TimeSpan?            ValidationRequestTimeout    = null,
                          Boolean              AllowUnadvertisedProfiles   = false,
                          TimeSpan?            MaxRetryAfterWait           = null,
                          IDNSClient?          DNSClient                   = null)
        {

            this.DirectoryURL               = DirectoryURL ?? throw new ArgumentNullException(nameof(DirectoryURL));
            this.accountKey                 = AccountKey   ?? throw new ArgumentNullException(nameof(AccountKey));
            this.accountURL                 = AccountURL;
            this.PollInterval               = PollInterval ?? TimeSpan.FromSeconds(2);
            this.PollTimeout                = PollTimeout  ?? TimeSpan.FromMinutes(3);
            this.TimeProvider               = TimeProvider ?? TimeProvider.System;
            this.AcceptLanguage             = String.IsNullOrWhiteSpace(AcceptLanguage) ? null : AcceptLanguage.Trim();
            this.ValidationRequestTimeout   = ValidationRequestTimeout ?? TimeSpan.FromSeconds(10);
            this.AllowUnadvertisedProfiles  = AllowUnadvertisedProfiles;
            this.MaxRetryAfterWait          = MaxRetryAfterWait ?? TimeSpan.FromSeconds(10);

            if (this.MaxRetryAfterWait < TimeSpan.Zero)
                throw new ArgumentOutOfRangeException(nameof(MaxRetryAfterWait), "The longest Retry-After waited out is not negative.");

            // A handler of the caller's connects as it does: a DNS client
            // beside it would not be asked, and should not seem to be.
            if (HTTPHandler is not null && DNSClient is not null)
                throw new ArgumentException("An HTTP handler connects by itself; give it a DNS client of its own (NameResolution.HTTPHandler), or give the DNS client here without one.", nameof(DNSClient));

            // PLAN of the PKI conformance tests, section 0.3, and Hermod's own
            // rule (NameResolution): a name is resolved by Hermod's DNS client,
            // never by the operating system. The machine's name servers by
            // default - made only when a host name is met, an IP address or
            // "localhost" needs none.
            this.givenDNSClient             = DNSClient;
            this.machineDNSClient           = HTTPHandler is null && DNSClient is null
                                                  ? new Lazy<DNSClient>(() => new DNSClient(), LazyThreadSafetyMode.ExecutionAndPublication)
                                                  : null;

            this.httpClient                 = new HttpClient(HTTPHandler ?? new SocketsHttpHandler {
                                                                                UseProxy         = false,
                                                                                ConnectCallback  = (context, cancellationToken) => NameResolution.ConnectCallback(
                                                                                                                                       NameResolution.TryLiteral(context.DnsEndPoint.Host, out _)
                                                                                                                                           ? null
                                                                                                                                           : this.DNSClient
                                                                                                                                   )(context, cancellationToken)
                                                                            },
                                                             disposeHandler: HTTPHandler is null) {
                                                  Timeout = TimeSpan.FromSeconds(60)
                                              };

            // RFC 8555, section 6.1: a client says who it is - the ACME software
            // and the HTTP client below it - and in which language it would like
            // to read the server's error messages.
            httpClient.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgent);

            if (this.AcceptLanguage is not null)
                httpClient.DefaultRequestHeaders.AcceptLanguage.ParseAdd(this.AcceptLanguage);

        }

        #endregion


        #region Events

        /// <summary>
        /// The account key changed: by <see cref="ChangeKeyAsync"/>, or because
        /// <see cref="CreateAccountAsync"/> had to open the account with a key
        /// of another algorithm. The new key is the account from now on; whoever
        /// keeps the key in a file writes it there - <see cref="ACMEAccountKey.ToPem"/> -
        /// or the next start opens another account. The client does not dispose
        /// either key.
        /// </summary>
        public event Action<ACMEAccountKey>?  OnAccountKeyChanged;

        #endregion


        #region GetDirectoryAsync(CancellationToken = default)

        /// <summary>
        /// The directory of the server - fetched once, and kept.
        /// </summary>
        public async Task<ACMEDirectory> GetDirectoryAsync(CancellationToken CancellationToken = default)
        {

            if (directory is not null)
                return directory;

            await directoryLock.WaitAsync(CancellationToken);

            try
            {

                if (directory is not null)
                    return directory;

                using var response = await httpClient.GetAsync(DirectoryURL, CancellationToken);
                var       text     = await response.Content.ReadAsStringAsync(CancellationToken);

                if (!response.IsSuccessStatusCode)
                    throw Failure($"The ACME directory at {DirectoryURL} could not be fetched", response, text);

                directory = new ACMEDirectory(ParseObject(text, DirectoryURL), DirectoryURL);
                return directory;

            }
            finally
            {
                directoryLock.Release();
            }

        }

        #endregion


        #region CreateAccountAsync(Contacts = null, TermsOfServiceAgreed = false, EABKeyId = null, EABHMACKey = null, ...)

        /// <summary>
        /// Open an account for the account key - or find the one it has already:
        /// an ACME server answers both alike (RFC 8555, section 7.3.1).
        /// </summary>
        /// <param name="Contacts">Where the certificate authority may write - e-mail addresses, with or without "mailto:".</param>
        /// <param name="TermsOfServiceAgreed">Whether the terms of service of the directory's meta data are agreed to. Let's Encrypt insists.</param>
        /// <param name="EABKeyId">For a server that requires an external account binding: the key identifier it gave.</param>
        /// <param name="EABHMACKey">And the MAC key, base64url-encoded, as it gave it.</param>
        /// <param name="CancellationToken">To give up.</param>
        /// <remarks>
        /// RFC 8555, section 6.2: a server that does not take the algorithm of the
        /// account key refuses with badSignatureAlgorithm and names those it
        /// takes. As no account exists for the key yet, the client makes a new
        /// key of the first of them it can sign with, and opens the account with
        /// that one: <see cref="AccountKey"/> is the new key then, and
        /// <see cref="OnAccountKeyChanged"/> says so - to be written where the
        /// first one was kept.
        /// </remarks>
        public async Task<ACMEAccount> CreateAccountAsync(IEnumerable<String>?  Contacts               = null,
                                                          Boolean               TermsOfServiceAgreed   = false,
                                                          String?               EABKeyId               = null,
                                                          String?               EABHMACKey             = null,
                                                          CancellationToken     CancellationToken      = default)
        {

            var directory  = await GetDirectoryAsync(CancellationToken);
            var contacts   = ContactURLs(Contacts);

            if (EABKeyId is not null || EABHMACKey is not null)
            {
                ArgumentNullException.ThrowIfNull(EABKeyId,   nameof(EABKeyId));
                ArgumentNullException.ThrowIfNull(EABHMACKey, nameof(EABHMACKey));
            }
            else if (directory.ExternalAccountRequired)
                throw new ACMEException($"The ACME server at {DirectoryURL} opens accounts only with an external account binding: its key identifier and MAC key.");

            // Built anew for each key: the external account binding binds the key.
            JObject Payload()
            {

                var payload = new JObject();

                if (contacts.Length > 0)
                    payload["contact"] = new JArray(contacts);

                if (TermsOfServiceAgreed)
                    payload["termsOfServiceAgreed"] = true;

                if (EABKeyId is not null && EABHMACKey is not null)
                    payload["externalAccountBinding"] = ExternalAccountBinding(EABKeyId, EABHMACKey, directory.NewAccount);

                return payload;

            }

            ACMEResponse response;

            try
            {
                response = await PostAsync(directory.NewAccount, Payload(), UseJWK: true, CancellationToken: CancellationToken);
            }
            catch (ACMEException e) when (e.Problem?.ShortType == "badSignatureAlgorithm" &&
                                          accountURL is null &&
                                          e.Problem.Algorithms.FirstOrDefault(ACMEAccountKey.Algorithms.Contains) is String algorithm &&
                                          algorithm != accountKey.Algorithm)
            {

                var givenKey  = accountKey;
                var newKey    = ACMEAccountKey.Generate(algorithm);

                accountKey    = newKey;

                try
                {
                    response = await PostAsync(directory.NewAccount, Payload(), UseJWK: true, CancellationToken: CancellationToken);
                }
                catch
                {
                    // Nothing was opened with it: the key the client was given stays.
                    accountKey = givenKey;
                    newKey.Dispose();
                    throw;
                }

                OnAccountKeyChanged?.Invoke(newKey);

            }

            return Account(response, Created: response.StatusCode == HttpStatusCode.Created);

        }

        #endregion

        #region FindAccountAsync(CancellationToken = default)

        /// <summary>
        /// The account of the account key, or null where it has none.
        /// </summary>
        public async Task<ACMEAccount?> FindAccountAsync(CancellationToken CancellationToken = default)
        {

            var directory = await GetDirectoryAsync(CancellationToken);

            try
            {

                var response = await PostAsync(directory.NewAccount,
                                               new JObject(new JProperty("onlyReturnExisting", true)),
                                               UseJWK:             true,
                                               CancellationToken:  CancellationToken);

                return Account(response, Created: false);

            }
            catch (ACMEException e) when (e.Problem?.ShortType == "accountDoesNotExist")
            {
                return null;
            }

        }

        #endregion

        #region GetAccountAsync(CancellationToken = default)

        /// <summary>
        /// The account as the server has it now: its status, its contacts and
        /// where its orders are listed.
        /// </summary>
        /// <remarks>
        /// Asked as an update that changes nothing - an empty object to the
        /// account URL (RFC 8555, section 7.3.2) - which every server answers
        /// with the account, where not all of them take a POST-as-GET of it.
        /// </remarks>
        public Task<ACMEAccount> GetAccountAsync(CancellationToken CancellationToken = default)

            => UpdateAsync(new JObject(), CancellationToken);

        #endregion

        #region UpdateAccountAsync(Contacts, CancellationToken = default)

        /// <summary>
        /// Give the account new contacts (RFC 8555, section 7.3.2) - all of
        /// them: the ones not given are gone afterwards, and none at all leaves
        /// the certificate authority no way to write.
        /// </summary>
        /// <param name="Contacts">Where the certificate authority may write - e-mail addresses, with or without "mailto:".</param>
        /// <param name="CancellationToken">To give up.</param>
        public Task<ACMEAccount> UpdateAccountAsync(IEnumerable<String>  Contacts,
                                                    CancellationToken    CancellationToken = default)

            => UpdateAsync(new JObject(new JProperty("contact", new JArray(ContactURLs(Contacts ?? throw new ArgumentNullException(nameof(Contacts)))))),
                           CancellationToken);

        #endregion

        #region DeactivateAccountAsync(CancellationToken = default)

        /// <summary>
        /// Close the account for good (RFC 8555, section 7.3.6): the server
        /// takes no request of its key any more, and the key cannot open
        /// another one. Its certificates stay valid until they expire.
        /// </summary>
        /// <param name="CancellationToken">To give up.</param>
        public Task<ACMEAccount> DeactivateAccountAsync(CancellationToken CancellationToken = default)

            => UpdateAsync(new JObject(new JProperty("status", "deactivated")), CancellationToken);

        #endregion

        #region ChangeKeyAsync(NewKey, CancellationToken = default)

        /// <summary>
        /// Roll the account over to another key (RFC 8555, section 7.3.5); from
        /// then on every request of this client is signed with it.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The new key signs a JWS that names the account and the old key; the
        /// old key signs the request that carries it. So both keys agree, and
        /// a server that knows only the old one takes it.
        /// </para>
        /// <para>
        /// The new key is the account from now on: whoever keeps the account
        /// key in a file (<see cref="ACMEAccountKey.LoadOrCreate"/>) writes the
        /// new one there (<see cref="ACMEAccountKey.ToPem"/>), or loses the
        /// account with the next start. A request of this client sent while
        /// the change is under way may still carry the old key's signature,
        /// and be refused.
        /// </para>
        /// </remarks>
        /// <param name="NewKey">The new account key. Not disposed by the client, as the first one is not.</param>
        /// <param name="CancellationToken">To give up.</param>
        /// <exception cref="ACMEException">Where the server offers no key change, or refuses it - with "conflict" where the new key is another account's already.</exception>
        public async Task<ACMEAccount> ChangeKeyAsync(ACMEAccountKey     NewKey,
                                                      CancellationToken  CancellationToken = default)
        {

            ArgumentNullException.ThrowIfNull(NewKey);

            var directory  = await GetDirectoryAsync(CancellationToken);
            var keyChange  = directory.KeyChange
                                 ?? throw new ACMEException($"The ACME server at {DirectoryURL} offers no key change: its directory names no 'keyChange'.");

            var account    = accountURL
                                 ?? throw new ACMEException($"The account key has no account at {DirectoryURL} yet: CreateAccountAsync opens one.");

            var oldKey     = accountKey;

            if (NewKey.Thumbprint == oldKey.Thumbprint)
                throw new ArgumentException("The new account key is the one the account has already.", nameof(NewKey));

            // RFC 8555, section 7.3.5: the inner JWS has the new key as its "jwk",
            // the "url" of the outer one, and no nonce; its payload names the
            // account and the old key, exactly as the server knows them.
            var inner      = JWS(NewKey.Sign,
                                 new JObject(
                                     new JProperty("alg",      NewKey.Algorithm),
                                     new JProperty("jwk",      NewKey.JWK),
                                     new JProperty("url",      keyChange.OriginalString)
                                 ),
                                 new JObject(
                                     new JProperty("account",  account.OriginalString),
                                     new JProperty("oldKey",   oldKey.JWK)
                                 ));

            var response   = await PostAsync(keyChange, inner, CancellationToken: CancellationToken);

            accountKey     = NewKey;

            OnAccountKeyChanged?.Invoke(NewKey);

            // The answer is the account, as Boulder and Pebble give it - or
            // nothing, which section 7.3.5 allows: then the account is asked
            // for, signed with the new key, which proves the change as well.
            return String.IsNullOrWhiteSpace(response.Text)
                       ? await GetAccountAsync(CancellationToken)
                       : Account(response, Created: false, Known: account);

        }

        #endregion

        #region GetOrdersAsync(CancellationToken = default)

        /// <summary>
        /// The URLs of the account's orders (RFC 8555, section 7.1.2.1): every
        /// page of the list, in the server's order.
        /// </summary>
        /// <remarks>
        /// A server need not list them all - Let's Encrypt, for one, lists only
        /// the pending ones, or none - so this is what the server says, not
        /// necessarily everything ever ordered.
        /// </remarks>
        /// <param name="CancellationToken">To give up.</param>
        public async Task<IReadOnlyList<Uri>> GetOrdersAsync(CancellationToken CancellationToken = default)
        {

            var page    = ordersURL ?? (await GetAccountAsync(CancellationToken)).Orders
                              ?? throw new ACMEException($"The account at {accountURL?.OriginalString} names no 'orders' URL.");

            var orders  = new List<Uri>();
            var seen    = new HashSet<String>(StringComparer.Ordinal);

            // RFC 8555, section 7.1.2.1: a long list comes in pages, each with a
            // Link header field of the relation "next" to the one after it. A
            // server that links back to a page already read ends the list.
            while (page is not null && seen.Add(page.OriginalString))
            {

                var response = await PostAsync(page, null, CancellationToken: CancellationToken);

                foreach (var order in response.JSON()["orders"] as JArray ?? [])
                    if (order.Type == JTokenType.String && Uri.TryCreate(order.Value<String>(), UriKind.Absolute, out var url))
                        orders.Add(url);

                page = response.Links.Where (link => link.Relation == "next").
                                      Select(link => link.Target).
                                      FirstOrDefault();

            }

            return orders;

        }

        #endregion


        #region NewOrderAsync(Identifiers, Profile = null, Replaces = null, CancellationToken = default)

        /// <summary>
        /// Order a certificate for the given names and addresses.
        /// </summary>
        /// <param name="Identifiers">What it is to be for.</param>
        /// <param name="Profile">The certificate profile, where the server offers several - Let's Encrypt's "shortlived", say.</param>
        /// <param name="Replaces">The ARI identifier of the certificate it replaces (RFC 9773, section 5).</param>
        /// <param name="CancellationToken">To give up.</param>
        public async Task<ACMEOrder> NewOrderAsync(IEnumerable<ACMEIdentifier>  Identifiers,
                                                   String?                      Profile             = null,
                                                   String?                      Replaces            = null,
                                                   CancellationToken            CancellationToken   = default)
        {

            var directory  = await GetDirectoryAsync(CancellationToken);
            var payload    = new JObject(
                                 new JProperty("identifiers", new JArray(Identifiers.Select(identifier => identifier.ToJSON())))
                             );

            // draft-ietf-acme-profiles, section 4: a profile the server does not
            // advertise is not asked for - unless it was agreed out of band.
            if (Profile is not null && !AllowUnadvertisedProfiles && !directory.Profiles.ContainsKey(Profile))
                throw new ACMEException(directory.Profiles.Count == 0
                                            ? $"The ACME server at {DirectoryURL} offers no certificate profiles, and so not '{Profile}'."
                                            : $"The ACME server at {DirectoryURL} offers no certificate profile '{Profile}', but {String.Join(", ", directory.Profiles.Keys.Select(name => $"'{name}'"))}.");

            if (Profile  is not null)
                payload["profile"]  = Profile;

            if (Replaces is not null)
                payload["replaces"] = Replaces;

            var response   = await PostAsync(directory.NewOrder, payload, CancellationToken: CancellationToken);

            return new ACMEOrder(response.JSON(),
                                 response.Location ?? throw new ACMEException($"The ACME server answered a new order without saying where it is."));

        }

        #endregion

        #region GetOrderAsync(OrderURL, CancellationToken = default)

        /// <summary>
        /// The order as it is now.
        /// </summary>
        public async Task<ACMEOrder> GetOrderAsync(Uri                OrderURL,
                                                   CancellationToken  CancellationToken = default)

            => new ((await PostAsync(OrderURL, null, CancellationToken: CancellationToken)).JSON(), OrderURL);

        #endregion

        #region GetAuthorizationAsync(AuthorizationURL, CancellationToken = default)

        /// <summary>
        /// The authorization as it is now.
        /// </summary>
        public async Task<ACMEAuthorization> GetAuthorizationAsync(Uri                AuthorizationURL,
                                                                   CancellationToken  CancellationToken = default)

            => new ((await PostAsync(AuthorizationURL, null, CancellationToken: CancellationToken)).JSON(), AuthorizationURL);

        #endregion

        #region DeactivateAuthorizationAsync(AuthorizationURL, CancellationToken = default)

        /// <summary>
        /// Give up an authorization (RFC 8555, section 7.5.2): the account no
        /// longer counts as in control of its identifier - after the domain was
        /// handed on, say, or where the authorization was won by mistake.
        /// </summary>
        /// <remarks>
        /// For good: a deactivated authorization is never valid again, and an
        /// order that needs it becomes invalid. A new order brings a new one.
        /// </remarks>
        /// <param name="AuthorizationURL">The authorization, as an order names it.</param>
        /// <param name="CancellationToken">To give up.</param>
        public async Task<ACMEAuthorization> DeactivateAuthorizationAsync(Uri                AuthorizationURL,
                                                                          CancellationToken  CancellationToken = default)
        {

            ArgumentNullException.ThrowIfNull(AuthorizationURL);

            return new ((await PostAsync(AuthorizationURL,
                                         new JObject(new JProperty("status", "deactivated")),
                                         CancellationToken: CancellationToken)).JSON(),
                        AuthorizationURL);

        }

        #endregion

        #region RespondToChallengeAsync(ChallengeURL, CancellationToken = default)

        /// <summary>
        /// Tell the server that the answer to the challenge is in place, and
        /// that it may look.
        /// </summary>
        public async Task<ACMEChallenge> RespondToChallengeAsync(Uri                ChallengeURL,
                                                                 CancellationToken  CancellationToken = default)

            => new ((await PostAsync(ChallengeURL, new JObject(), CancellationToken: CancellationToken)).JSON());

        #endregion

        #region FinalizeAsync(Order, CertificateSigningRequest, CancellationToken = default)

        /// <summary>
        /// Send the certificate signing request of a ready order.
        /// </summary>
        /// <param name="Order">The order, with every authorization won.</param>
        /// <param name="CertificateSigningRequest">The PKCS#10 request, DER-encoded.</param>
        /// <param name="CancellationToken">To give up.</param>
        public async Task<ACMEOrder> FinalizeAsync(ACMEOrder          Order,
                                                   Byte[]             CertificateSigningRequest,
                                                   CancellationToken  CancellationToken = default)

            => new ((await PostAsync(Order.Finalize,
                                     new JObject(new JProperty("csr", Base64Url.EncodeToString(CertificateSigningRequest))),
                                     CancellationToken: CancellationToken)).JSON(),
                    Order.URL);

        #endregion

        #region DownloadCertificateAsync(CertificateURL, CancellationToken = default)

        /// <summary>
        /// The issued certificate and its intermediates, in PEM.
        /// </summary>
        /// <exception cref="ACMEException">When the download holds anything but certificates (RFC 8555, section 11.4).</exception>
        public async Task<String> DownloadCertificateAsync(Uri                CertificateURL,
                                                           CancellationToken  CancellationToken = default)

            => (await DownloadChainAsync(CertificateURL, CancellationToken)).Chain;

        #endregion

        #region (private) DownloadChainAsync(CertificateURL, CancellationToken)

        /// <summary>
        /// A chain, and where the server says there are others of the same
        /// certificate: its "alternate" links (RFC 8555, section 7.4.2).
        /// </summary>
        private async Task<(String Chain, IReadOnlyList<Uri> Alternates)> DownloadChainAsync(Uri                CertificateURL,
                                                                                             CancellationToken  CancellationToken)
        {

            var response = await PostAsync(CertificateURL,
                                           null,
                                           Accept:             "application/pem-certificate-chain",
                                           CancellationToken:  CancellationToken);

            CheckCertificatesOnly(response.Text, CertificateURL);

            return (response.Text,
                    response.Links.Where (link => link.Relation == "alternate").
                                   Select(link => link.Target).
                                   Distinct().
                                   ToArray());

        }

        #endregion

        #region (private) ChainsAsync(CertificateURL, PreferredChain, CancellationToken)

        /// <summary>
        /// The most alternate chains fetched: Let's Encrypt has offered one at a
        /// time, and a server that lists hundreds is not to be followed.
        /// </summary>
        private const Int32 MaxAlternateChains = 8;

        /// <summary>
        /// The chain of an issued certificate - the preferred one, where one is
        /// asked for and offered - and the others the server offers.
        /// </summary>
        /// <remarks>
        /// The certificate is issued already, and its key exists only here: an
        /// alternate chain that cannot be fetched, or that is not of the same
        /// certificate, is left out rather than failing the whole issuance.
        /// </remarks>
        private async Task<(String Chain, IReadOnlyList<String> Others)> ChainsAsync(Uri                CertificateURL,
                                                                                     String?            PreferredChain,
                                                                                     CancellationToken  CancellationToken)
        {

            var (defaultChain, alternateURLs) = await DownloadChainAsync(CertificateURL, CancellationToken);
            var leaf                          = FirstCertificate(defaultChain);
            var chains                        = new List<String> { defaultChain };

            foreach (var alternateURL in alternateURLs.Take(MaxAlternateChains))
            {

                CancellationToken.ThrowIfCancellationRequested();

                try
                {

                    var (alternate, _) = await DownloadChainAsync(alternateURL, CancellationToken);

                    if (leaf is not null && FirstCertificate(alternate)?.SequenceEqual(leaf) == true)
                        chains.Add(alternate);

                }
                catch (ACMEException)
                { }
                catch (HttpRequestException)
                { }
                // The HttpClient's timeout, not the caller giving up.
                catch (OperationCanceledException) when (!CancellationToken.IsCancellationRequested)
                { }

            }

            var chosen = PreferredChain is not null
                             ? chains.FirstOrDefault(chain => String.Equals(TopIssuer(chain), PreferredChain.Trim(), StringComparison.OrdinalIgnoreCase)) ?? defaultChain
                             : defaultChain;

            return (chosen, chains.Where(chain => !ReferenceEquals(chain, chosen)).ToArray());

        }

        #endregion

        #region (static) TopIssuer(Chain)

        /// <summary>
        /// The name of the issuer of the topmost certificate of a chain in PEM -
        /// its common name, as certbot's --preferred-chain matches it: "ISRG
        /// Root X1" for Let's Encrypt's chain that ends in its own root. Null
        /// for a text without a certificate.
        /// </summary>
        public static String? TopIssuer(String Chain)
        {

            var certificates = new X509Certificate2Collection();

            try
            {
                certificates.ImportFromPem(Chain);
            }
            catch (CryptographicException)
            {
                return null;
            }

            try
            {

                if (certificates.Count == 0)
                    return null;

                var name = certificates[^1].GetNameInfo(X509NameType.SimpleName, forIssuer: true);

                return String.IsNullOrEmpty(name) ? null : name;

            }
            finally
            {
                foreach (var certificate in certificates)
                    certificate.Dispose();
            }

        }

        private static Byte[]? FirstCertificate(String Chain)
        {

            var certificates = new X509Certificate2Collection();

            try
            {
                certificates.ImportFromPem(Chain);
                return certificates.Count > 0 ? certificates[0].RawData : null;
            }
            catch (CryptographicException)
            {
                return null;
            }
            finally
            {
                foreach (var certificate in certificates)
                    certificate.Dispose();
            }

        }

        #endregion

        #region (static) CheckCertificatesOnly(Chain, Source)

        /// <summary>
        /// RFC 8555, section 11.4: a certificate chain that holds anything but
        /// certificates - a private key of the server's choosing, say, which
        /// whatever reads a key out of the chain file would take - is rejected
        /// as invalid: every "-----BEGIN" is followed by "CERTIFICATE", and
        /// there is one at least.
        /// </summary>
        internal static void CheckCertificatesOnly(String  Chain,
                                                   Uri     Source)
        {

            const String begin        = "-----BEGIN";
            const String certificate  = "-----BEGIN CERTIFICATE-----";

            var blocks = 0;

            for (var index = Chain.IndexOf(begin, StringComparison.Ordinal);
                     index >= 0;
                     index = Chain.IndexOf(begin, index + begin.Length, StringComparison.Ordinal))
            {

                if (String.CompareOrdinal(Chain, index, certificate, 0, certificate.Length) != 0)
                {
                    var end   = Chain.IndexOfAny([ '\r', '\n' ], index);
                    var label = Chain[index..(end >= 0 ? end : Chain.Length)];
                    throw new ACMEException($"The certificate chain at {Source.OriginalString} holds something but certificates - \"{(label.Length > 64 ? label[..64] + "..." : label)}\" - and is rejected (RFC 8555, section 11.4).");
                }

                blocks++;

            }

            if (blocks == 0)
                throw new ACMEException($"The certificate chain at {Source.OriginalString} holds no certificate.");

        }

        #endregion

        #region RevokeCertificateAsync(Certificate, Reason = null, CancellationToken = default)

        /// <summary>
        /// Revoke a certificate of this account (RFC 8555, section 7.6).
        /// </summary>
        /// <param name="Certificate">The certificate.</param>
        /// <param name="Reason">The CRL reason code (RFC 5280, section 5.3.1): 4 for "superseded", 1 for "keyCompromise"...</param>
        /// <param name="CancellationToken">To give up.</param>
        public async Task RevokeCertificateAsync(X509Certificate2   Certificate,
                                                 Int32?             Reason              = null,
                                                 CancellationToken  CancellationToken   = default)
        {

            var directory = await GetDirectoryAsync(CancellationToken);
            var payload   = new JObject(new JProperty("certificate", Base64Url.EncodeToString(Certificate.RawData)));

            if (Reason.HasValue)
                payload["reason"] = Reason.Value;

            await PostAsync(directory.RevokeCertificate ?? throw new ACMEException($"The ACME server at {DirectoryURL} revokes no certificates."),
                            payload,
                            CancellationToken: CancellationToken);

        }

        #endregion


        #region RevokeCertificateByItsKeyAsync(Certificate, CertificateKey = null, Reason = null, CancellationToken = default)

        /// <summary>
        /// Revoke a certificate by its own key, without an account (RFC 8555,
        /// section 7.6): the request is signed by the certificate's private key,
        /// which it carries as its "jwk". For a certificate whose account is
        /// lost - or another account's, whose key has been compromised.
        /// </summary>
        /// <remarks>
        /// Needs no account, nor the one that ordered the certificate: whoever
        /// holds the key may revoke - the client may be one without any account.
        /// </remarks>
        /// <param name="Certificate">The certificate - with its private key, unless that is given apart.</param>
        /// <param name="CertificateKey">Its private key, RSA or ECDSA (P-256, P-384, P-521), where the certificate does not carry it. Not disposed.</param>
        /// <param name="Reason">The CRL reason code (RFC 5280, section 5.3.1): 1 for "keyCompromise", 4 for "superseded"...</param>
        /// <param name="CancellationToken">To give up.</param>
        /// <exception cref="ArgumentException">Where there is no private key, or it is not the certificate's.</exception>
        public async Task RevokeCertificateByItsKeyAsync(X509Certificate2      Certificate,
                                                         AsymmetricAlgorithm?  CertificateKey      = null,
                                                         Int32?                Reason              = null,
                                                         CancellationToken     CancellationToken   = default)
        {

            ArgumentNullException.ThrowIfNull(Certificate);

            AsymmetricAlgorithm? ownKey = null;

            try
            {

                var key = CertificateKey
                              ?? (ownKey = (AsymmetricAlgorithm?) Certificate.GetECDsaPrivateKey() ?? Certificate.GetRSAPrivateKey())
                              ?? throw new ArgumentException("The certificate carries no private key: give it as CertificateKey.", nameof(Certificate));

                if (!key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(Certificate.PublicKey.ExportSubjectPublicKeyInfo()))
                    throw new ArgumentException("The key is not the certificate's.", nameof(CertificateKey));

                var signer    = CertificateKeySigner(key);
                var directory = await GetDirectoryAsync(CancellationToken);
                var payload   = new JObject(new JProperty("certificate", Base64Url.EncodeToString(Certificate.RawData)));

                if (Reason.HasValue)
                    payload["reason"] = Reason.Value;

                await PostAsync(directory.RevokeCertificate ?? throw new ACMEException($"The ACME server at {DirectoryURL} revokes no certificates."),
                                payload,
                                SignedBy:           signer,
                                CancellationToken:  CancellationToken);

            }
            finally
            {
                ownKey?.Dispose();
            }

        }

        #endregion

        #region (private static) CertificateKeySigner(Key)

        /// <summary>
        /// What signs a request by a certificate's key (RFC 7518, section 3.1):
        /// ES256, ES384 or ES512 by the curve of an ECDSA key, RS256 for RSA.
        /// </summary>
        private static JWSSigner CertificateKeySigner(AsymmetricAlgorithm Key)
        {
            var (algorithm, jwk, sign) = JWSKey.Of(Key);
            return new JWSSigner(algorithm, jwk, sign);
        }

        #endregion


        #region (static) CertificateIdentifier(Certificate)

        /// <summary>
        /// The ARI identifier of a certificate (RFC 9773, section 4.1): the key
        /// identifier of its issuer and its serial number, both base64url-encoded,
        /// with a dot between them. Null for a certificate without an authority
        /// key identifier, which no ACME server issues.
        /// </summary>
        public static String? CertificateIdentifier(X509Certificate2 Certificate)
        {

            foreach (var extension in Certificate.Extensions)
            {
                if (extension.Oid?.Value == "2.5.29.35")
                {

                    var keyIdentifier = new X509AuthorityKeyIdentifierExtension(extension.RawData, extension.Critical).KeyIdentifier;

                    if (keyIdentifier is null)
                        return null;

                    // The serial number as its DER INTEGER content octets: big-endian,
                    // with the leading zero octet a positive number with its high bit
                    // set has. The hex of SerialNumber is exactly those octets.
                    return $"{Base64Url.EncodeToString(keyIdentifier.Value.Span)}.{Base64Url.EncodeToString(Convert.FromHexString(Certificate.SerialNumber))}";

                }
            }

            return null;

        }

        #endregion

        #region GetRenewalInfoAsync(Certificate, CancellationToken = default)

        /// <summary>
        /// When the certificate authority would have the given certificate
        /// renewed (ARI, RFC 9773) - or null, where it does not say.
        /// </summary>
        /// <remarks>
        /// A plain GET, not signed: the window of a certificate is no secret.
        /// </remarks>
        public async Task<ACMERenewalInfo?> GetRenewalInfoAsync(X509Certificate2   Certificate,
                                                                CancellationToken  CancellationToken = default)
        {

            var directory   = await GetDirectoryAsync(CancellationToken);
            var identifier  = CertificateIdentifier(Certificate);

            if (directory.RenewalInfo is null || identifier is null)
                return null;

            using var response = await httpClient.GetAsync($"{directory.RenewalInfo.OriginalString.TrimEnd('/')}/{identifier}", CancellationToken);
            var       text     = await response.Content.ReadAsStringAsync(CancellationToken);

            if (response.StatusCode == HttpStatusCode.NotFound)
                return null;

            if (!response.IsSuccessStatusCode)
                throw Failure($"The renewal information of {Certificate.Subject} could not be fetched", response, text);

            var json    = ParseObject(text, directory.RenewalInfo);
            var window  = json["suggestedWindow"] as JObject;
            var start   = ACMEJSON.Timestamp(window?["start"]);
            var end     = ACMEJSON.Timestamp(window?["end"]);

            if (start is null || end is null)
                throw new ACMEException($"The renewal information of {Certificate.Subject} has no suggested window.");

            // RFC 9773, section 4.2: a window that ends when or before it starts is
            // invalid, and is taken as no answer at all.
            if (end <= start)
                throw new ACMEException($"The renewal information of {Certificate.Subject} suggests a window that ends ({end:u}) when or before it starts ({start:u}): no window.");

            return new ACMERenewalInfo(
                       start.Value,
                       end.Value,
                       json["explanationURL"]?.Value<String>() is String explanation && Uri.TryCreate(explanation, UriKind.Absolute, out var explanationURL) ? explanationURL : null,
                       RetryAfter(response, TimeProvider.GetUtcNow())
                   );

        }

        #endregion


        #region ObtainCertificateAsync(Names, Responders, KeyType = ECDSA_P256, Profile = null, Replacing = null, PreferredChain = null, CancellationToken = default)

        /// <summary>
        /// Order a certificate, prove control of everything it is for, have it
        /// issued and fetch it: the whole of RFC 8555, section 7.4, in one call.
        /// </summary>
        /// <param name="Names">The DNS names - "*.example.org" for a wildcard - and IP addresses it is to be for.</param>
        /// <param name="Responders">What answers the challenges; for each name, the first that can and that the server offers.</param>
        /// <param name="KeyType">The kind of the new certificate's key - a new one for every certificate.</param>
        /// <param name="Profile">The certificate profile, where the server offers several.</param>
        /// <param name="Replacing">The certificate this one replaces, so that the server may know (ARI).</param>
        /// <param name="PreferredChain">The chain to take where the server offers several (RFC 8555, section 7.4.2): the one whose topmost certificate is issued by this common name - "ISRG Root X1", say - as certbot's --preferred-chain. The server's default chain where none is.</param>
        /// <param name="CancellationToken">To give up.</param>
        public async Task<ACMECertificate> ObtainCertificateAsync(IEnumerable<String>                   Names,
                                                                  IEnumerable<IACMEChallengeResponder>  Responders,
                                                                  ACMEKeyType                           KeyType             = ACMEKeyType.ECDSA_P256,
                                                                  String?                               Profile             = null,
                                                                  X509Certificate2?                     Replacing           = null,
                                                                  String?                               PreferredChain      = null,
                                                                  CancellationToken                     CancellationToken   = default)
        {

            var identifiers  = Names.Select(ACMEIdentifier.From).Distinct().ToArray();
            var responders   = Responders.ToArray();

            if (identifiers.Length == 0)
                throw new ArgumentException("A certificate is for at least one name.", nameof(Names));

            if (AccountURL is null && await FindAccountAsync(CancellationToken) is null)
                throw new ACMEException($"The account key has no account at {DirectoryURL} yet: CreateAccountAsync opens one.");

            var directory    = await GetDirectoryAsync(CancellationToken);
            var replaces     = Replacing is not null && directory.RenewalInfo is not null
                                   ? CertificateIdentifier(Replacing)
                                   : null;

            ACMEOrder order;

            try
            {
                order = await NewOrderAsync(identifiers, Profile, replaces, CancellationToken);
            }
            catch (ACMEException e) when (replaces is not null && e.Problem?.ShortType is "alreadyReplaced" or "conflict" or "malformed")
            {
                // Replaced already - by an order that never finished, say. Then it
                // is a new certificate, not a replacement.
                order = await NewOrderAsync(identifiers, Profile, null, CancellationToken);
            }

            if (order.Status is "pending")
                await AuthorizeAsync(order, responders, CancellationToken);

            order = await PollOrderAsync(order.URL, status => status is "pending", "to be ready", CancellationToken);

            if (order.Status is "ready")
            {

                var (csr, keyPem) = CertificateSigningRequest(identifiers, KeyType);

                order = await FinalizeAsync(order, csr, CancellationToken);
                order = await PollOrderAsync(order.URL, status => status is "processing" or "ready", "to be issued", CancellationToken);

                if (order.Status != "valid" || order.Certificate is null)
                    throw order.Error is not null
                              ? new ACMEException($"The order at {order.URL} was not issued", order.Error)
                              : new ACMEException($"The order at {order.URL} was not issued: it is {order.Status}.");

                var (fullChainPem, alternateChains) = await ChainsAsync(order.Certificate, PreferredChain, CancellationToken);

                return ACMECertificate.FromPem(fullChainPem, keyPem, order.Certificate.ToString(), alternateChains);

            }

            throw order.Error is not null
                      ? new ACMEException($"The order at {order.URL} is {order.Status}", order.Error)
                      : new ACMEException($"The order at {order.URL} is {order.Status}, not ready to be finalized.");

        }

        #endregion

        #region (private) AuthorizeAsync(Order, Responders, CancellationToken)

        /// <summary>
        /// Win every authorization of an order that is not won yet: prepare all
        /// answers, wait until they can be seen, tell the server to look at all
        /// of them, and wait for its verdicts. And take the answers away again,
        /// whatever came of it.
        /// </summary>
        private async Task AuthorizeAsync(ACMEOrder                  Order,
                                          IACMEChallengeResponder[]  Responders,
                                          CancellationToken          CancellationToken)
        {

            var open = new List<(IACMEChallengeResponder Responder, ACMEChallengeTask Task, ACMEChallenge Challenge, ACMEAuthorization Authorization)>();

            try
            {

                foreach (var authorizationURL in Order.Authorizations)
                {

                    var authorization = await GetAuthorizationAsync(authorizationURL, CancellationToken);

                    if (authorization.Status == "valid")
                        continue;

                    if (authorization.Status != "pending")
                        throw new ACMEException($"The authorization of {authorization.Identifier} is {authorization.Status}.");

                    var (responder, challenge) = Responders.
                                                     Where (responder => responder.CanAnswer(authorization.Identifier, authorization.Wildcard)).
                                                     SelectMany(responder => authorization.Challenges.
                                                                                 Where (challenge => challenge.Type == responder.ChallengeType).
                                                                                 Select(challenge => (responder, challenge))).
                                                     FirstOrDefault();

                    if (responder is null || challenge is null)
                        throw new ACMEException(
                                  $"Nothing here can prove control of {(authorization.Wildcard ? "*." : "")}{authorization.Identifier}: " +
                                  $"the server offers {String.Join(", ", authorization.Challenges.Select(challenge => challenge.Type))}, " +
                                  $"and here there is {(Responders.Length == 0 ? "no responder" : String.Join(", ", Responders.Select(responder => responder.ChallengeType)))}" +
                                  (authorization.Wildcard ? " - a wildcard is proven by dns-01 only." : "."));

                    var task = new ACMEChallengeTask(
                                   authorization.Identifier,
                                   authorization.Wildcard,
                                   challenge.Type,
                                   challenge.Token,
                                   AccountKey.KeyAuthorization(challenge.Token)
                               );

                    open.Add((responder, task, challenge, authorization));

                    await responder.PrepareAsync(task, CancellationToken);

                }

                foreach (var responder in open.Select(challenge => challenge.Responder).Distinct())
                    await responder.AwaitPublicationAsync(CancellationToken);

                var decided = new HashSet<ACMEChallengeTask>();

                foreach (var (_, task, challenge, _) in open)
                {
                    if ((await RespondToChallengeAsync(challenge.URL, CancellationToken)).Status is not "pending" and not "processing")
                        decided.Add(task);
                }

                var failures = new List<(ACMEAuthorization Authorization, ACMEProblem? Problem)>();

                // RFC 8555, section 7.5.1: where the client can tell when the server
                // has validated - a responder that serves the validation request -
                // it does not begin polling before. One timeout for all of them: a
                // server that never asks is polled all the same, a little later.
                using var validationTimeout = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
                validationTimeout.CancelAfter(ValidationRequestTimeout);

                foreach (var (responder, task, _, authorization) in open)
                {

                    if (!decided.Contains(task))
                    {
                        try
                        {
                            await responder.AwaitValidationAsync(task, validationTimeout.Token);
                        }
                        catch (Exception) when (!CancellationToken.IsCancellationRequested)
                        {
                            // Not seen in time, or the responder cannot say: then poll.
                        }
                    }

                    var result = await PollAuthorizationAsync(authorization.URL, CancellationToken);

                    if (result.Status != "valid")
                        failures.Add((result,
                                      result.Challenges.FirstOrDefault(challenge => challenge.Type == task.Type && challenge.Error is not null)?.Error ??
                                      result.Challenges.FirstOrDefault(challenge => challenge.Error is not null)?.Error));

                }

                if (failures.Count > 0)
                {

                    var message = $"Control of {String.Join(", ", failures.Select(failure => failure.Authorization.Identifier))} was not proven";

                    throw failures[0].Problem is ACMEProblem problem
                              ? new ACMEException(message, failures.Count == 1
                                                               ? problem
                                                               : problem with { Subproblems = failures.Where (failure => failure.Problem is not null).
                                                                                                       Select(failure => failure.Problem! with { Identifier = failure.Authorization.Identifier }).
                                                                                                       ToArray() })
                              : new ACMEException($"{message}.");

                }

            }
            finally
            {
                foreach (var (responder, task, _, _) in open)
                {
                    try
                    {
                        await responder.CleanUpAsync(task, CancellationToken.None);
                    }
                    catch
                    {
                        // An answer left behind is harmless: it answers a token nobody will
                        // ask for again. A failure here must not hide the one before it.
                    }
                }
            }

        }

        #endregion

        #region (private) PollAuthorizationAsync(AuthorizationURL, CancellationToken)

        private async Task<ACMEAuthorization> PollAuthorizationAsync(Uri                AuthorizationURL,
                                                                     CancellationToken  CancellationToken)
        {

            var deadline = TimeProvider.GetUtcNow() + PollTimeout;

            while (true)
            {

                var response       = await PostAsync(AuthorizationURL, null, CancellationToken: CancellationToken);
                var authorization  = new ACMEAuthorization(response.JSON(), AuthorizationURL);

                if (authorization.Status is not "pending" and not "processing")
                    return authorization;

                await WaitAsync(response.RetryAfter, deadline, $"the authorization of {authorization.Identifier}", CancellationToken);

            }

        }

        #endregion

        #region (private) PollOrderAsync(OrderURL, NotDoneYet, What, CancellationToken)

        private async Task<ACMEOrder> PollOrderAsync(Uri                  OrderURL,
                                                     Func<String, Boolean> NotDoneYet,
                                                     String               What,
                                                     CancellationToken    CancellationToken)
        {

            var deadline = TimeProvider.GetUtcNow() + PollTimeout;

            while (true)
            {

                var response  = await PostAsync(OrderURL, null, CancellationToken: CancellationToken);
                var order     = new ACMEOrder(response.JSON(), OrderURL);

                if (!NotDoneYet(order.Status))
                    return order;

                await WaitAsync(response.RetryAfter, deadline, $"the order at {OrderURL} {What}", CancellationToken);

            }

        }

        #endregion

        #region (private) WaitAsync(RetryAfter, Deadline, What, CancellationToken)

        private async Task WaitAsync(TimeSpan?          RetryAfter,
                                     DateTimeOffset     Deadline,
                                     String             What,
                                     CancellationToken  CancellationToken)
        {

            var left = Deadline - TimeProvider.GetUtcNow();

            if (left <= TimeSpan.Zero)
                throw new ACMEException($"Waited {PollTimeout} for {What}, in vain.");

            // As long as the server asks, but not longer than there is time left,
            // and not more often than every tenth of a second.
            var delay = RetryAfter ?? PollInterval;

            if (delay < TimeSpan.FromMilliseconds(100))
                delay = TimeSpan.FromMilliseconds(100);

            if (delay > left)
                delay = left;

            await Task.Delay(delay, TimeProvider, CancellationToken);

        }

        #endregion

        #region (private static) CertificateSigningRequest(Identifiers, KeyType)

        /// <summary>
        /// A new key and the PKCS#10 request for a certificate of it, for the
        /// given names and addresses - all of them as subject alternative names,
        /// and the first DNS name as the common name as well, where it fits.
        /// </summary>
        internal static (Byte[] CSR, String KeyPem) CertificateSigningRequest(IReadOnlyList<ACMEIdentifier>  Identifiers,
                                                                              ACMEKeyType                    KeyType)
        {

            using AsymmetricAlgorithm key = KeyType switch {
                                                ACMEKeyType.ECDSA_P384  => ECDsa.Create(ECCurve.NamedCurves.nistP384),
                                                ACMEKeyType.RSA_2048    => RSA.Create(2048),
                                                ACMEKeyType.RSA_4096    => RSA.Create(4096),
                                                _                       => ECDsa.Create(ECCurve.NamedCurves.nistP256)
                                            };

            // A common name is limited to 64 characters (RFC 5280, ub-common-name),
            // and is no more than a courtesy: the names that count are the
            // subject alternative ones.
            var commonName  = Identifiers.FirstOrDefault(identifier => identifier.Type == "dns" && identifier.Value.Length <= 64)?.Value;
            var subject     = new X500DistinguishedName(commonName is not null ? $"CN={commonName}" : "");

            var request     = key switch {
                                  ECDsa ecdsa  => new CertificateRequest(subject, ecdsa, KeyType == ACMEKeyType.ECDSA_P384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256),
                                  RSA   rsa    => new CertificateRequest(subject, rsa,   HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                                  _            => throw new InvalidOperationException()
                              };

            var names       = new SubjectAlternativeNameBuilder();

            foreach (var identifier in Identifiers)
            {
                if (identifier.Type == "ip")
                    names.AddIpAddress(System.Net.IPAddress.Parse(identifier.Value));
                else
                    names.AddDnsName(identifier.Value);
            }

            request.CertificateExtensions.Add(names.Build());

            // With the final newline that ExportPkcs8PrivateKeyPem leaves out and
            // certbot's privkey.pem has: "cat privkey.pem fullchain.pem" relies on it.
            return (request.CreateSigningRequest(),
                    key.ExportPkcs8PrivateKeyPem() + "\n");

        }

        #endregion


        #region (private) PostAsync(URL, Payload, UseJWK = false, Accept = null, SignedBy = null, CancellationToken = default)

        /// <summary>
        /// Send a signed request: with the payload, or with none for a
        /// POST-as-GET.
        /// </summary>
        /// <param name="SignedBy">Another key than the account's to sign with, as its "jwk": a certificate's own, for its revocation.</param>
        private async Task<ACMEResponse> PostAsync(Uri                URL,
                                                   JObject?           Payload,
                                                   Boolean            UseJWK              = false,
                                                   String?            Accept              = null,
                                                   JWSSigner?         SignedBy            = null,
                                                   CancellationToken  CancellationToken   = default)
        {

            var directory = await GetDirectoryAsync(CancellationToken);

            if (!UseJWK && SignedBy is null && accountURL is null)
                throw new ACMEException($"The account key has no account at {DirectoryURL} yet: CreateAccountAsync opens one.");

            // The nonce of a badNonce answer, for the retry of it (RFC 8555, section 6.5).
            String? retryNonce = null;

            var busyRetries = 0;

            for (var attempt = 0; ; attempt++)
            {

                // One key for the header and the signature, even where ChangeKeyAsync
                // swaps it meanwhile.
                var key    = accountKey;
                var signer = SignedBy ?? new JWSSigner(key.Algorithm, key.JWK, key.Sign);

                // RFC 8555, sections 6.4 and 6.2: the "url" and the "kid" are the exact
                // strings the server handed out - Uri.ToString() would unescape and
                // normalize them, OriginalString is what was received.
                var header = new JObject(
                                 new JProperty("alg",    signer.Algorithm),
                                 new JProperty("nonce",  retryNonce ?? await NonceAsync(directory, CancellationToken)),
                                 new JProperty("url",    URL.OriginalString)
                             );

                retryNonce = null;

                if (UseJWK || SignedBy is not null)
                    header["jwk"] = signer.JWK;
                else
                    header["kid"] = accountURL!.OriginalString;

                using var request = new HttpRequestMessage(HttpMethod.Post, URL) {
                                        Content = new StringContent(JWS(signer.Sign, header, Payload).ToString(Formatting.None), Encoding.UTF8)
                                    };

                // Exactly this, without a charset (RFC 8555, section 6.2).
                request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/jose+json");

                if (Accept is not null)
                    request.Headers.Accept.ParseAdd(Accept);

                using var response = await httpClient.SendAsync(request, CancellationToken);
                var nonce = ValidNonce(response);

                var text  = await response.Content.ReadAsStringAsync(CancellationToken);

                if (response.IsSuccessStatusCode)
                {

                    RememberNonce(nonce);

                    return new ACMEResponse(response.StatusCode,
                                            text,
                                            // An absolute Location as it was received, a relative one resolved.
                                            response.Headers.Location is Uri location
                                                ? location.IsAbsoluteUri ? location : new Uri(URL, location)
                                                : null,
                                            RetryAfter(response, TimeProvider.GetUtcNow()),
                                            Links(response, URL),
                                            URL);

                }

                var failure = Failure($"{URL.OriginalString} refused the request", response, text);

                // RFC 8555, section 6.5: the answer to a bad nonce carries a good one,
                // and the retry MUST use exactly that one - not an older one of the pool.
                if (failure.Problem?.ShortType == "badNonce" && attempt < MaxBadNonceRetries)
                {
                    retryNonce = nonce;
                    continue;
                }

                RememberNonce(nonce);

                // RFC 8555, section 6.6: a busy server - a 503, or a rate limit -
                // may say when to come back. Soon enough, the client waits and sends
                // the request again; a refused request did nothing, so that is safe.
                if ((response.StatusCode == HttpStatusCode.ServiceUnavailable || failure.Problem?.ShortType == "rateLimited") &&
                    failure.RetryAfter is TimeSpan wait &&
                    wait <= MaxRetryAfterWait &&
                    busyRetries++ < MaxBusyRetries)
                {
                    await Task.Delay(wait < TimeSpan.Zero ? TimeSpan.Zero : wait, TimeProvider, CancellationToken);
                    continue;
                }

                throw failure;

            }

        }

        #endregion

        #region (private) JWS(Header, Payload)

        /// <summary>
        /// The flattened JSON serialization of a JWS (RFC 7515, section 7.2.2).
        /// </summary>
        private static JObject JWS(Func<Byte[], Byte[]>  Sign,
                                   JObject               Header,
                                   JObject?              Payload)
        {

            var protectedHeader  = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(Header.ToString(Formatting.None)));
            var payload          = Payload is not null
                                       ? Base64Url.EncodeToString(Encoding.UTF8.GetBytes(Payload.ToString(Formatting.None)))
                                       : "";

            return new JObject(
                       new JProperty("protected",  protectedHeader),
                       new JProperty("payload",    payload),
                       new JProperty("signature",  Base64Url.EncodeToString(Sign(Encoding.ASCII.GetBytes($"{protectedHeader}.{payload}"))))
                   );

        }

        #endregion

        #region (private) ExternalAccountBinding(KeyId, HMACKey, NewAccountURL)

        /// <summary>
        /// The external account binding (RFC 8555, section 7.3.4): the account
        /// key, signed with the MAC key the certificate authority gave out of
        /// band - which tells it whose account this is.
        /// </summary>
        private JObject ExternalAccountBinding(String  KeyId,
                                               String  HMACKey,
                                               Uri     NewAccountURL)
        {

            var protectedHeader  = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(new JObject(
                                                                                       new JProperty("alg",  "HS256"),
                                                                                       new JProperty("kid",  KeyId),
                                                                                       new JProperty("url",  NewAccountURL.OriginalString)
                                                                                   ).ToString(Formatting.None)));

            var payload          = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(AccountKey.JWK.ToString(Formatting.None)));

            var signature        = HMACSHA256.HashData(Base64Url.DecodeFromChars(HMACKey.Trim().TrimEnd('=')),
                                                       Encoding.ASCII.GetBytes($"{protectedHeader}.{payload}"));

            return new JObject(
                       new JProperty("protected",  protectedHeader),
                       new JProperty("payload",    payload),
                       new JProperty("signature",  Base64Url.EncodeToString(signature))
                   );

        }

        #endregion

        #region (private) NonceAsync(Directory, CancellationToken)

        private async Task<String> NonceAsync(ACMEDirectory      Directory,
                                              CancellationToken  CancellationToken)
        {

            if (nonces.TryDequeue(out var nonce))
                return nonce;

            // An answer without a valid nonce is asked again, a few times: the
            // invalid one is ignored (RFC 8555, section 6.5.1), not sent.
            for (var attempt = 0; ; attempt++)
            {

                using var request   = new HttpRequestMessage(HttpMethod.Head, Directory.NewNonce);
                using var response  = await httpClient.SendAsync(request, CancellationToken);

                if (ValidNonce(response) is String fresh)
                    return fresh;

                if (attempt >= MaxBadNonceRetries)
                    throw new ACMEException($"The ACME server at {Directory.NewNonce.OriginalString} handed out no valid nonce (HTTP {(Int32) response.StatusCode}).");

            }

        }

        #endregion

        #region (private static) ValidNonce(Response)

        /// <summary>
        /// The Replay-Nonce of an answer, if it has a valid one: base64url, without
        /// padding (RFC 8555, section 6.5.1). An invalid one is ignored.
        /// </summary>
        private static String? ValidNonce(HttpResponseMessage Response)

            => Response.Headers.TryGetValues("Replay-Nonce", out var values) &&
               values.FirstOrDefault() is String nonce &&
               IsValidNonce(nonce)
                   ? nonce
                   : null;

        /// <summary>
        /// Whether the text is a nonce RFC 8555, section 6.5.1 allows: one
        /// character of the base64url alphabet at least, and nothing else.
        /// </summary>
        internal static Boolean IsValidNonce(String? Nonce)

            => !String.IsNullOrEmpty(Nonce) &&
               Nonce.All(character => character is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or '_');

        #endregion

        #region (private) RememberNonce(Nonce)

        private void RememberNonce(String? Nonce)
        {

            if (Nonce is null)
                return;

            nonces.Enqueue(Nonce);

            // Nonces are used one by one, and a server forgets old ones; there
            // is no point in keeping more than a handful.
            while (nonces.Count > 16)
                nonces.TryDequeue(out _);

        }

        #endregion

        #region (private) Account(Response, Created)

        /// <summary>
        /// The account of an answer: at the URL the answer names - a newAccount
        /// one does (RFC 8555, section 7.3) - or at the known one, for an
        /// answer to a request sent there.
        /// </summary>
        private ACMEAccount Account(ACMEResponse  Response,
                                    Boolean       Created,
                                    Uri?          Known   = null)
        {

            var url    = Known ?? Response.Location ?? throw new ACMEException("The ACME server answered for an account without saying where it is.");
            var json   = Response.JSON();
            var orders = json["orders"]?.Type == JTokenType.String && Uri.TryCreate(json["orders"]!.Value<String>(), UriKind.Absolute, out var list)
                             ? list
                             : null;

            accountURL = url;

            if (orders is not null)
                ordersURL = orders;

            return new ACMEAccount(
                       url,
                       json["status"]?.Value<String>() ?? "valid",
                       (json["contact"] as JArray)?.Select(contact => contact.Value<String>() ?? "").ToArray() ?? [],
                       Created,
                       orders
                   );

        }

        #endregion

        #region (private) UpdateAsync(Payload, CancellationToken)

        /// <summary>
        /// Post the changed fields of the account to its URL (RFC 8555,
        /// section 7.3.2) - none, to read it.
        /// </summary>
        private async Task<ACMEAccount> UpdateAsync(JObject            Payload,
                                                    CancellationToken  CancellationToken)
        {

            var account  = accountURL
                               ?? (await FindAccountAsync(CancellationToken))?.URL
                               ?? throw new ACMEException($"The account key has no account at {DirectoryURL}: CreateAccountAsync opens one.");

            var response = await PostAsync(account, Payload, CancellationToken: CancellationToken);

            return Account(response, Created: false, Known: account);

        }

        #endregion

        #region (private static) ContactURLs(Contacts)

        /// <summary>
        /// The contacts as URLs: an address without a scheme is a "mailto:" one.
        /// </summary>
        private static String[] ContactURLs(IEnumerable<String>? Contacts)
        {

            var contacts = Contacts?.Where (contact => !String.IsNullOrWhiteSpace(contact)).
                                     Select(contact => contact.Contains(':') ? contact.Trim() : $"mailto:{contact.Trim()}").
                                     ToArray() ?? [];

            // RFC 8555, section 7.3: no "mailto" URL with hfields, nor with more
            // than one address - a server refuses it, so it is refused here.
            foreach (var contact in contacts)
            {
                if (contact.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase))
                {

                    if (contact.Contains('?'))
                        throw new ArgumentException($"The contact '{contact}' has header fields (\"?...\"), which an ACME server refuses (RFC 8555, section 7.3).", nameof(Contacts));

                    // A raw comma separates addresses (RFC 6068, section 2); one that is
                    // part of an address is percent-encoded, and stays allowed.
                    if (contact.Contains(','))
                        throw new ArgumentException($"The contact '{contact}' names more than one address, which an ACME server refuses (RFC 8555, section 7.3): one contact per address.", nameof(Contacts));

                }
            }

            return contacts;

        }

        #endregion

        #region (private) Failure(Message, Response, Text)

        private ACMEException Failure(String               Message,
                                      HttpResponseMessage  Response,
                                      String               Text)
        {

            ACMEProblem? problem = null;

            try
            {
                if (Text.TrimStart().StartsWith('{'))
                    problem = ACMEProblem.Parse(JsonConvert.DeserializeObject<JObject>(Text, jsonSettings));
            }
            catch (JsonException)
            { }

            if (problem is null)
                return new ACMEException($"{Message}: HTTP {(Int32) Response.StatusCode} {Response.ReasonPhrase}");

            // RFC 8555, section 7.3.3: changed terms of service come with a link to
            // them - and the problem's "instance" is where the user agrees.
            var termsOfService = Links(Response, Response.RequestMessage?.RequestUri ?? DirectoryURL).
                                     Where (link => link.Relation == "terms-of-service").
                                     Select(link => link.Target).
                                     FirstOrDefault();

            return new ACMEException(Message,
                                     problem,
                                     RetryAfter(Response, TimeProvider.GetUtcNow()),
                                     termsOfService);

        }

        #endregion

        #region (private static) RetryAfter(Response, Now)

        /// <summary>
        /// How long the answer asks to wait: its seconds, or the time until its
        /// date - by the clock the client waits by, <see cref="TimeProvider"/>,
        /// which is the one <paramref name="Now"/> is read from.
        /// </summary>
        private static TimeSpan? RetryAfter(HttpResponseMessage  Response,
                                            DateTimeOffset       Now)

            => Response.Headers.RetryAfter switch {
                   { Delta: TimeSpan delta }          => delta,
                   { Date:  DateTimeOffset date }     => date - Now is var wait && wait > TimeSpan.Zero ? wait : TimeSpan.Zero,
                   _                                  => null
               };

        #endregion

        #region (internal static) Links(Response, Base)

        /// <summary>
        /// The Link header fields of an answer (RFC 8288): every relation of
        /// every link, in lower case, with its target resolved against the URL
        /// the request went to.
        /// </summary>
        private static IReadOnlyList<(String Relation, Uri Target)> Links(HttpResponseMessage  Response,
                                                                         Uri                  Base)

            => Response.Headers.TryGetValues("Link", out var values)
                   ? Links(values, Base)
                   : [];

        /// <summary>
        /// The links of the values of Link header fields (RFC 8288, section 3):
        /// "&lt;target&gt;; rel=..." each, several of them to a field, separated by
        /// commas - which a target or a quoted parameter may contain as well.
        /// </summary>
        internal static IReadOnlyList<(String Relation, Uri Target)> Links(IEnumerable<String>  Values,
                                                                          Uri                  Base)
        {

            var links = new List<(String, Uri)>();

            foreach (var value in Values)
            {
                foreach (var link in Split(value, ','))
                {

                    var text = link.Trim();

                    if (!text.StartsWith('<') || text.IndexOf('>') is var end && end < 0)
                        continue;

                    if (!Uri.TryCreate(Base, text[1..end].Trim(), out var target))
                        continue;

                    foreach (var parameter in Split(text[(end + 1)..], ';'))
                    {

                        var equals = parameter.IndexOf('=');

                        if (equals < 0 || !parameter[..equals].Trim().Equals("rel", StringComparison.OrdinalIgnoreCase))
                            continue;

                        // RFC 8288, section 3.3: one or more relation types, separated
                        // by spaces, compared without regard to case.
                        foreach (var relation in parameter[(equals + 1)..].Trim().Trim('"').Split(' ', StringSplitOptions.RemoveEmptyEntries))
                            links.Add((relation.ToLowerInvariant(), target));

                        // Section 3.3: only the first "rel" counts.
                        break;

                    }

                }
            }

            return links;

            // Split at the separator where it is neither inside "<...>" nor inside quotes.
            static IEnumerable<String> Split(String Text, Char Separator)
            {

                var start    = 0;
                var inTarget = false;
                var inQuotes = false;

                for (var i = 0; i < Text.Length; i++)
                {
                    switch (Text[i])
                    {
                        case '<'  when !inQuotes:                        inTarget = true;        break;
                        case '>'  when !inQuotes:                        inTarget = false;       break;
                        case '\\' when inQuotes:                        i++;                    break;
                        case '"'  when !inTarget:                        inQuotes = !inQuotes;   break;
                        case var c when c == Separator && !inTarget && !inQuotes:
                            yield return Text[start..i];
                            start = i + 1;
                            break;
                    }
                }

                yield return Text[start..];

            }

        }

        #endregion

        #region (private static) ParseObject(Text, Source)

        private static JObject ParseObject(String  Text,
                                           Uri     Source)
        {
            try
            {
                return JsonConvert.DeserializeObject<JObject>(Text, jsonSettings)
                           ?? throw new ACMEException($"{Source} answered with no JSON object.");
            }
            catch (JsonException e)
            {
                throw new ACMEException($"{Source} answered with no JSON object: {e.Message}", e);
            }
        }

        #endregion


        #region (private) JWSSigner

        /// <summary>
        /// A key a request is signed by: its JWS algorithm, its public key as a
        /// JWK, and what signs.
        /// </summary>
        private sealed record JWSSigner(String               Algorithm,
                                        JObject              JWK,
                                        Func<Byte[], Byte[]> Sign);

        #endregion

        #region (private) ACMEResponse

        private sealed record ACMEResponse(HttpStatusCode                               StatusCode,
                                           String                                       Text,
                                           Uri?                                         Location,
                                           TimeSpan?                                    RetryAfter,
                                           IReadOnlyList<(String Relation, Uri Target)>  Links,
                                           Uri                                          Source)
        {
            public JObject JSON()
                => ParseObject(Text, Source);
        }

        #endregion

        #region Dispose()

        /// <summary>
        /// Close the HTTP client.
        /// </summary>
        public void Dispose()
        {

            httpClient.Dispose();
            directoryLock.Dispose();

            // Only its own: a DNS client given is the caller's.
            if (machineDNSClient?.IsValueCreated == true)
                machineDNSClient.Value.Dispose();

        }

        #endregion

    }

}
