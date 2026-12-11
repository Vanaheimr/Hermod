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
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.ACME.Server
{

    using IPAddress = System.Net.IPAddress;

    /// <summary>
    /// How much a line of the server's log weighs.
    /// </summary>
    public enum ACMEServerLogLevel
    {
        Info,
        Notice,
        Warning,
        Error
    }

    /// <summary>
    /// A line of the server's log, with the tags it is filed under:
    /// "acme", and "security" or "configuration" where it is one of those.
    /// </summary>
    public delegate void ACMEServerLogger(ACMEServerLogLevel  Level,
                                          String              Message,
                                          String[]            Tags);


    /// <summary>
    /// An ACME server (RFC 8555): the certificate of a server signed by an
    /// issuer (<see cref="IACMEIssuer"/>) for whoever proves that its names
    /// are theirs, and renewed by its ACME client without anybody there.
    /// </summary>
    /// <remarks>
    /// <para>
    /// | | |
    /// |---|---|
    /// | <c>GET {Path}/directory</c> | where everything else is, RFC 8555, section 7.1.1 - what a client is pointed at |
    /// | <c>HEAD, GET {Path}/new-nonce</c> | a nonce for the next request |
    /// | <c>POST {Path}/new-account</c>, <c>/acct/{id}</c>, <c>/acct/{id}/orders</c>, <c>/key-change</c> | an account: opened - with an external account binding where the server asks for one - found, changed, deactivated, its orders, a new key for it |
    /// | <c>POST {Path}/new-order</c>, <c>/order/{id}</c>, <c>/finalize/{id}</c> | an order for names - "dns", wildcards among them, and "ip" of RFC 8738 - and its CSR signed once every name is proven |
    /// | <c>POST {Path}/authz/{id}</c>, <c>/chall/{id}</c> | what proves a name: http-01 and dns-01, and tls-alpn-01 where asked for |
    /// | <c>POST {Path}/cert/{id}</c> | the certificate, with the CAs above it, as application/pem-certificate-chain - and a Link rel="alternate" to each other chain |
    /// | <c>POST {Path}/cert/{id}/alternate/{n}</c> | the n-th other chain of it (RFC 8555, section 7.4.2) |
    /// | <c>POST {Path}/revoke-cert</c> | a certificate revoked - by its account, by an account that proved its names, or with its own key |
    /// | <c>GET {Path}/renewal-info/{id}</c> | when a certificate should be renewed, RFC 9773 |
    /// </para>
    /// <para>
    /// Every request but the directory, the nonces and the renewal
    /// information is a JWS (RFC 8555, section 6.2), and is checked as Let's
    /// Encrypt checks it: a nonce handed out and not used before, the URL it
    /// was sent to, a "jwk" for a new account and a "kid" for everything else,
    /// and a signature of ES256, ES384, ES512, RS256, PS256 or EdDSA by the
    /// key of the account. What answers is a problem document of RFC 7807,
    /// with a fresh nonce, as every answer has one.
    /// </para>
    /// <para>
    /// A name is proven as RFC 8555, section 8, has it: http-01 asks for the
    /// key authorization at "/.well-known/acme-challenge/{token}" on port 80
    /// of the name - following redirects, as Let's Encrypt does - and dns-01
    /// looks for its digest in the TXT records of "_acme-challenge" below the
    /// name, through the validator's DNS client. Where the settings name it,
    /// tls-alpn-01 (RFC 8737) shakes hands with port 443 of the name by ALPN
    /// "acme-tls/1" and looks for the digest in the certificate shown. A
    /// wildcard is proven by dns-01 only, an address by http-01 or
    /// tls-alpn-01 (RFC 8738). A name once proven stays proven for its
    /// account for 30 days.
    /// </para>
    /// <para>
    /// What is signed is a certificate of the profile the order asked for -
    /// draft-ietf-acme-profiles - or of the default: for the names of the
    /// order exactly, with the first of them as its common name, and with
    /// nothing else of the CSR but its key. That is the issuer's to do.
    /// </para>
    /// <para>
    /// The accounts, the keys of external account bindings, and which
    /// certificate was signed for which account are kept in the file of the
    /// <see cref="ACMEState"/>. Orders, authorizations and nonces are kept in
    /// memory: a restart forgets an order not finished, which its client then
    /// places anew.
    /// </para>
    /// </remarks>
    public sealed class ACMEServer
    {

        #region Data

        /// <summary>
        /// Where an ACME server is by default, below the root of its HTTP server.
        /// </summary>
        public const            String           DefaultPath              = "/acme";

        private static readonly HTTPContentType  ProblemContentType       = ContentType("application/problem+json");

        private static readonly HTTPContentType  PEMChainContentType      = ContentType("application/pem-certificate-chain");

        /// <summary>
        /// How many names an order has at most - as at Let's Encrypt.
        /// </summary>
        public const            Int32            MaxACMEIdentifiers       = 100;

        /// <summary>
        /// The reasons a certificate is revoked for over ACME - those of
        /// RFC 5280 a subscriber may give, as at Let's Encrypt.
        /// </summary>
        private static readonly IReadOnlyList<Int32> ACMERevocationReasons = [ 0, 1, 3, 4, 5 ];

        /// <summary>
        /// How often a client is asked to look at its renewal information again.
        /// </summary>
        private static readonly TimeSpan         RenewalInfoRetryAfter    = TimeSpan.FromHours(6);


        /// <summary>
        /// The log of the server, as the host files it.
        /// </summary>
        private readonly ServerLog Log;

        private readonly Func<HTTPRequest, String> root;

        private volatile ACMEServerSettings settings;

        #endregion

        #region Properties

        /// <summary>What signs.</summary>
        public IACMEIssuer         Issuer     { get; }

        /// <summary>The accounts, the keys of bindings, what was signed, and in memory the orders.</summary>
        public ACMEState           State      { get; }

        /// <summary>What looks at the challenges.</summary>
        public ACMEValidator       Validator  { get; }

        /// <summary>Where the server is, below the root of its HTTP server: "/acme".</summary>
        public String              Path       { get; }

        /// <summary>The "website" of the directory's "meta", or null.</summary>
        public String?             Website    { get; set; }

        /// <summary>
        /// What the server signs, for whom and for which names - changed at
        /// any time, and taken by the next request.
        /// </summary>
        public ACMEServerSettings  Settings
        {
            get => settings;
            set => settings = value ?? ACMEServerSettings.None;
        }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// An ACME server - registered at an HTTP server by <see cref="AttachTo"/>.
        /// </summary>
        /// <param name="Issuer">What signs.</param>
        /// <param name="State">The accounts and orders, and the file they are kept in.</param>
        /// <param name="Validator">What looks at the challenges.</param>
        /// <param name="Settings">What it signs; nothing where none are given.</param>
        /// <param name="Path">Where it is, below the root of its HTTP server: "/acme" by default.</param>
        /// <param name="Root">The scheme and the host a request was sent to, as the client sees them - behind a proxy what the proxy says: "https://pki.example.org". By default the request's own Host, by HTTP.</param>
        /// <param name="Website">The "website" of the directory's "meta".</param>
        /// <param name="Logger">Where the log goes; nowhere by default.</param>
        public ACMEServer(IACMEIssuer                  Issuer,
                          ACMEState                    State,
                          ACMEValidator                Validator,
                          ACMEServerSettings?          Settings   = null,
                          String                       Path       = DefaultPath,
                          Func<HTTPRequest, String>?   Root       = null,
                          String?                      Website    = null,
                          ACMEServerLogger?            Logger     = null)
        {

            this.Issuer     = Issuer;
            this.State      = State;
            this.Validator  = Validator;
            this.settings   = Settings ?? ACMEServerSettings.None;
            this.Path       = "/" + Path.Trim('/');
            this.Website    = Website;
            this.root       = Root ?? (request => $"http://{request.Host}");
            this.Log        = new ServerLog(Logger);

        }

        #endregion


        #region AttachTo(HTTPServer)

        /// <summary>
        /// The resources of ACME registered at <see cref="Path"/> of the given
        /// HTTP server - an HTTP API of their own there, which is returned.
        /// </summary>
        public HTTPAPI AttachTo(HTTPServer HTTPServer)
        {

            var acme = HTTPServer.AddHTTPAPI(HTTPPath.Parse(Path));

            RegisterAt(acme);

            return acme;

        }

        #endregion

        #region RegisterAt(API)

        /// <summary>
        /// The resources of ACME registered at the given HTTP API, which is
        /// at <see cref="Path"/> of its HTTP server.
        /// </summary>
        public void RegisterAt(HTTPAPI acme)
        {

            acme.AddHandler(HTTPPath.Root + "directory",          ACMEDirectory,                 HTTPMethod.GET);
            acme.AddHandler(HTTPPath.Root + "new-nonce",          request => ACMENewNonce(request, HTTPStatusCode.OK),         HTTPMethod.HEAD);
            acme.AddHandler(HTTPPath.Root + "new-nonce",          request => ACMENewNonce(request, HTTPStatusCode.NoContent),  HTTPMethod.GET);

            // RFC 8555, section 6.3: the directory and newNonce are fetched
            // by POST-as-GET as well, signed by an account.
            acme.AddHandler(HTTPPath.Root + "directory",          request => Task.FromResult(ACMEHandle(request, ACMEKey.Account, (request, jws) => PostAsGet(jws, ACMEDirectory(request).Result))),                           HTTPMethod.POST);
            acme.AddHandler(HTTPPath.Root + "new-nonce",          request => Task.FromResult(ACMEHandle(request, ACMEKey.Account, (request, jws) => PostAsGet(jws, ACMENewNonce(request, HTTPStatusCode.NoContent).Result))), HTTPMethod.POST);
            acme.AddHandler(HTTPPath.Root + "renewal-info/{id}",  ACMERenewalInfo,               HTTPMethod.GET);

            ACMEPost(acme, "new-account",       ACMEKey.JWK,       (request, jws) => ACMENewAccount   (request, jws));
            ACMEPost(acme, "acct/{id}",         ACMEKey.Account,   (request, jws) => ACMEUpdateAccount(request, jws, IdOfACME(request)));
            ACMEPost(acme, "acct/{id}/orders",  ACMEKey.Account,   (request, jws) => ACMEOrders       (request, jws, IdOfACME(request)));
            ACMEPost(acme, "key-change",        ACMEKey.Account,   (request, jws) => ACMEKeyChange    (request, jws));
            ACMEPost(acme, "new-order",         ACMEKey.Account,   (request, jws) => ACMENewOrder     (request, jws));
            ACMEPost(acme, "order/{id}",        ACMEKey.Account,   (request, jws) => ACMEGetOrder     (request, jws, IdOfACME(request)));
            ACMEPost(acme, "authz/{id}",        ACMEKey.Account,   (request, jws) => ACMEAuthz        (request, jws, IdOfACME(request)));
            ACMEPost(acme, "chall/{id}",        ACMEKey.Account,   (request, jws) => ACMEChallenge    (request, jws, IdOfACME(request)));
            ACMEPost(acme, "finalize/{id}",     ACMEKey.Account,   (request, jws) => ACMEFinalizeAsync(request, jws, IdOfACME(request)));
            ACMEPost(acme, "cert/{id}",         ACMEKey.Account,   (request, jws) => ACMECertificate  (request, jws, IdOfACME(request)));
            ACMEPost(acme, "cert/{id}/alternate/{n}",
                                                ACMEKey.Account,   (request, jws) => ACMECertificate  (request, jws, IdOfACME(request),
                                                                                                       request.ParsedURLParameters.Length > 1 ? request.ParsedURLParameters[1] : ""));
            ACMEPost(acme, "revoke-cert",       ACMEKey.Either,    (request, jws) => ACMERevoke       (request, jws));

        }

        private void ACMEPost(HTTPAPI                                           API,
                              String                                            Path,
                              ACMEKey                                           Key,
                              Func<HTTPRequest, ACMERequest, HTTPResponse>      Handler)

            => ACMEPost(API, Path, Key, (request, jws) => Task.FromResult(Handler(request, jws)));

        private void ACMEPost(HTTPAPI                                           API,
                              String                                            Path,
                              ACMEKey                                           Key,
                              Func<HTTPRequest, ACMERequest, Task<HTTPResponse>> Handler)

        {

            API.AddHandler(HTTPPath.Root + Path,
                           request => ACMEHandleAsync(request, Key, Handler),
                           HTTPMethod.POST);

            // RFC 8555, section 6.3: a GET of what is POSTed to, or fetched by
            // POST-as-GET, is 405 and a problem of the type "malformed".
            API.AddHandler(HTTPPath.Root + Path,
                           request => Task.FromResult(ACMEProblemResponse(request,
                                                                          Settings.Enabled
                                                                              ? new ACMEProblem(405, "malformed", "This resource of ACME is POSTed to, or fetched by POST-as-GET - not by GET.")
                                                                              : NoACME(),
                                                                          Allow: "POST")),
                           HTTPMethod.GET);

        }

        /// <summary>
        /// The answer to a POST-as-GET of what is fetched by GET too: the
        /// directory and newNonce.
        /// </summary>
        private static HTTPResponse PostAsGet(ACMERequest   JWS,
                                              HTTPResponse  Answer)

            => JWS.JWS.IsPostAsGet
                   ? Answer
                   : throw new ACMEProblem(400, "malformed", "This resource is fetched by POST-as-GET: a JWS with an empty payload.");

        private static String IdOfACME(HTTPRequest Request)

            => Request.ParsedURLParameters.Length > 0
                   ? Request.ParsedURLParameters[0]
                   : "";

        #endregion



        #region (private) ACMEDirectory(Request) / ACMENewNonce(Request, StatusCode)

        /// <summary>
        /// GET /acme/directory: where everything else is (RFC 8555, section
        /// 7.1.1), what is asked of a new account, and the profiles.
        /// </summary>
        private Task<HTTPResponse> ACMEDirectory(HTTPRequest Request)
        {

            var settings = Settings;

            if (!settings.Enabled)
                return Task.FromResult(ACMEProblemResponse(Request, NoACME()));

            var base_    = ACMEBase(Request);

            var meta     = new JObject(
                               new JProperty("externalAccountRequired",  settings.ExternalAccountRequired)
                           );

            // RFC 8555, section 7.1.1: "website" is a string - or not there,
            // never null.
            if (Website is String website)
                meta.AddFirst(new JProperty("website", website));

            // RFC 8555, section 7.1.1: the names CAA records give this CA.
            if (settings.ChecksCAA)
                meta.Add(new JProperty("caaIdentities", new JArray(settings.CAAIdentities)));

            if (settings.TermsOfService is String terms)
                meta.AddFirst(new JProperty("termsOfService", terms));

            if (settings.Profiles.Count > 0)
                meta.Add(new JProperty("profiles", new JObject(settings.Profiles.OrderBy(profile => profile.Key, StringComparer.Ordinal).
                                                                                  Select (profile => new JProperty(profile.Key, DescriptionURL(profile.Value))))));

            var directory = new JObject(
                                new JProperty("newNonce",     $"{base_}/new-nonce"),
                                new JProperty("newAccount",   $"{base_}/new-account"),
                                new JProperty("newOrder",     $"{base_}/new-order"),
                                new JProperty("revokeCert",   $"{base_}/revoke-cert"),
                                new JProperty("keyChange",    $"{base_}/key-change"),
                                new JProperty("renewalInfo",  $"{base_}/renewal-info"),
                                new JProperty("meta",         meta)
                            );

            return Task.FromResult(new HTTPResponse.Builder(Request) {
                                       HTTPStatusCode  = HTTPStatusCode.OK,
                                       ContentType     = HTTPContentType.Application.JSON_UTF8,
                                       Content         = Encoding.UTF8.GetBytes(directory.ToString(Formatting.Indented)),
                                       CacheControl    = "public, max-age=0, no-cache"
                                   }.WithCommonSecurityHeaders().AsImmutable);

        }

        /// <summary>
        /// What the directory says of a profile: a URL, as
        /// draft-ietf-acme-profiles-03, section 3, asks - of its description,
        /// as a data URI, where the server has no page of it.
        /// </summary>
        private String DescriptionURL(ACMEServerProfile Profile)

            => "data:text/plain;charset=utf-8," + Uri.EscapeDataString(Profile.Description ?? $"A {Issuer.InWords(Profile)} of {Profile.ValidDays} days.");

        /// <summary>
        /// HEAD and GET /acme/new-nonce: a nonce, in Replay-Nonce (RFC 8555,
        /// section 7.2).
        /// </summary>
        private Task<HTTPResponse> ACMENewNonce(HTTPRequest     Request,
                                                HTTPStatusCode  StatusCode)
        {

            if (!Settings.Enabled)
                return Task.FromResult(ACMEProblemResponse(Request, NoACME()));

            return Task.FromResult(WithACMEHeaders(new HTTPResponse.Builder(Request) {
                                                       HTTPStatusCode  = StatusCode
                                                   }, Request).AsImmutable);

        }

        #endregion

        #region (private) ACMENewAccount(Request, JWS)

        /// <summary>
        /// POST /acme/new-account: an account for the key that signed - or the
        /// one it has already (RFC 8555, section 7.3).
        /// </summary>
        private HTTPResponse ACMENewAccount(HTTPRequest  Request,
                                            ACMERequest  JWS)
        {

            var settings    = Settings;
            var jwk         = JWS.JWS.JWK!;
            var thumbprint  = ACMEJWS.Thumbprint(jwk);
            var payload     = JWS.JWS.Payload ?? throw new ACMEProblem(400, "malformed", "A new account is asked for with a payload: {\"termsOfServiceAgreed\", \"contact\"}.");

            #region The account the key has already

            // 200 and the account's URL (RFC 8555, section 7.3.1) - or 401
            // where it is no longer valid.
            HTTPResponse Existing(ACMEAccount Account)
            {

                if (Account.Status != "valid")
                    throw new ACMEProblem(401, "unauthorized", $"The account of this key is {Account.Status}.");

                return ACMEJSONResponse(Request, HTTPStatusCode.OK, AccountJSON(Account, JWS.Base), AccountURL(Account, JWS.Base));

            }

            if (State.AccountByThumbprint(thumbprint) is ACMEAccount existing)
                return Existing(existing);

            if (payload["onlyReturnExisting"]?.Type == JTokenType.Boolean && payload.Value<Boolean>("onlyReturnExisting"))
                throw new ACMEProblem(400, "accountDoesNotExist", "This key has no account here.");

            #endregion

            #region The terms of service, and who to write to

            var agreed = payload["termsOfServiceAgreed"]?.Type == JTokenType.Boolean && payload.Value<Boolean>("termsOfServiceAgreed");

            if (settings.TermsOfService is String terms && !agreed)
                throw new ACMEProblem(400, "malformed", $"An account is opened by agreeing to the terms of service at {terms}: \"termsOfServiceAgreed\": true.");

            var contacts = ContactsOf(payload);

            #endregion

            #region The external account binding

            ACMEExternalAccountKey? externalKey = null;
            JObject?                bindingSent = null;

            if (payload["externalAccountBinding"] is JToken bindingToken && bindingToken.Type != JTokenType.Null)
            {

                if (bindingToken is not JObject bindingJSON)
                    throw new ACMEProblem(400, "malformed", "\"externalAccountBinding\" is a JWS.");

                var binding = ACMEJWS.Parse(bindingJSON, MACAllowed: true);

                externalKey = binding.KeyId is String keyId ? State.ExternalAccountKey(keyId) : null;

                if (externalKey is null)
                    throw new ACMEProblem(401, "unauthorized", $"'{binding.KeyId}' is no key of an external account binding of this server.");

                if (externalKey.BoundTo is not null)
                    throw new ACMEProblem(401, "unauthorized", $"The key '{externalKey.KeyId}' of an external account binding opened an account already, and opens no other.");

                if (binding.URL != $"{JWS.Base}/new-account")
                    throw new ACMEProblem(400, "malformed", "The external account binding is for another URL than new-account's.");

                if (binding.Nonce is not null)
                    throw new ACMEProblem(400, "malformed", "An external account binding has no nonce (RFC 8555, section 7.3.4).");

                if (!binding.MACHolds(externalKey.MACKey))
                    throw new ACMEProblem(401, "unauthorized", $"The MAC of the external account binding '{externalKey.KeyId}' does not hold.");

                if (binding.Payload is null || ACMEJWS.Thumbprint(binding.Payload) != thumbprint)
                    throw new ACMEProblem(400, "malformed", "The external account binding binds another key than the one that signed.");

                // Written back in the account object as it was sent (RFC 8555,
                // section 7.3.4).
                bindingSent = (JObject) bindingJSON.DeepClone();

            }

            else if (settings.ExternalAccountRequired)
                throw new ACMEProblem(400, "externalAccountRequired", "An account is opened here with a key of an external account binding, which the operator of the server makes.");

            #endregion

            var account = new ACMEAccount(
                              Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant(),
                              jwk,
                              contacts,
                              "valid",
                              State.Now,
                              agreed,
                              externalKey?.KeyId,
                              externalKey?.CreatedBy,
                              bindingSent
                          );

            if (!State.TryAdd(account, out var taken, out var error))
            {

                // Another request of the key, at the same time, opened its
                // account since it was looked for above: this one is answered
                // as it would be one after the other, with that account (RFC
                // 8555, section 7.3.1) - S-21 of the PKIConformanceTests.
                if (taken && State.AccountByThumbprint(thumbprint) is ACMEAccount opened)
                    return Existing(opened);

                throw taken
                          ? new ACMEProblem(401, "unauthorized", error)
                          : new ACMEProblem(500, "serverInternal", error);

            }

            Log.Notice($"ACME: the account '{account.Id}' was opened{ContactsOf(account)}" +
                       (externalKey is null ? "" : $", with the key '{externalKey.KeyId}' of '{externalKey.CreatedBy}'") + ".",
                       "pki", "acme", "security");

            return ACMEJSONResponse(Request, HTTPStatusCode.Created, AccountJSON(account, JWS.Base), AccountURL(account, JWS.Base));

        }

        /// <summary>
        /// The contacts of a new or a changed account: "mailto:" URLs of one
        /// address each (RFC 8555, section 7.3).
        /// </summary>
        private static List<String> ContactsOf(JObject Payload)
        {

            var contacts = new List<String>();

            if (Payload["contact"] is not JToken token || token.Type == JTokenType.Null)
                return contacts;

            if (token is not JArray array || array.Any(entry => entry.Type != JTokenType.String))
                throw new ACMEProblem(400, "invalidContact", "\"contact\" is a list of \"mailto:\" URLs.");

            if (array.Count > 10)
                throw new ACMEProblem(400, "invalidContact", "An account has ten contacts at most.");

            foreach (var contact in array.Select(entry => entry.Value<String>()!.Trim()))
            {

                if (!contact.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase))
                    throw new ACMEProblem(400, "unsupportedContact", $"'{contact}' is no \"mailto:\" URL, which is the one kind of contact here.");

                var address = contact["mailto:".Length..];

                if (address.Length == 0 || address.Contains(',') || address.Contains('?') ||
                    address.IndexOf('@') <= 0 || address.IndexOf('@') != address.LastIndexOf('@') || address.IndexOf('@') == address.Length - 1)
                {
                    throw new ACMEProblem(400, "invalidContact", $"'{contact}' is no \"mailto:\" URL of one mail address.");
                }

                if (!contacts.Contains(contact, StringComparer.OrdinalIgnoreCase))
                    contacts.Add(contact);

            }

            return contacts;

        }

        private static String ContactsOf(ACMEAccount Account)

            => Account.Contacts.Count == 0
                   ? ""
                   : $" ({String.Join(", ", Account.Contacts.Select(contact => contact.Replace("mailto:", "", StringComparison.OrdinalIgnoreCase)))})";

        #endregion

        #region (private) ACMEUpdateAccount(Request, JWS, Id) / ACMEOrders(Request, JWS, Id)

        /// <summary>
        /// POST /acme/acct/{id}: the account - and with a payload, its contacts
        /// changed, or itself deactivated for good (RFC 8555, sections 7.3.2
        /// and 7.3.6).
        /// </summary>
        private HTTPResponse ACMEUpdateAccount(HTTPRequest  Request,
                                               ACMERequest  JWS,
                                               String       Id)
        {

            var account = OwnAccount(JWS, Id);

            if (JWS.JWS.Payload is JObject payload)
            {

                if (payload["status"] is JToken status && status.Type != JTokenType.Null)
                {

                    if (status.Type != JTokenType.String || status.Value<String>() != "deactivated")
                        throw new ACMEProblem(400, "malformed", "The one status an account is given is \"deactivated\".");

                    if (!State.TryChange(account, one => one.Status = "deactivated", out var error))
                        throw new ACMEProblem(500, "serverInternal", error);

                    Log.Notice($"ACME: the account '{account.Id}'{ContactsOf(account)} deactivated itself.", "pki", "acme", "security");

                }

                else if (payload["contact"] is not null)
                {

                    var contacts = ContactsOf(payload);

                    if (!State.TryChange(account, one => one.Contacts = contacts, out var error))
                        throw new ACMEProblem(500, "serverInternal", error);

                }

            }

            return ACMEJSONResponse(Request, HTTPStatusCode.OK, AccountJSON(account, JWS.Base), AccountURL(account, JWS.Base));

        }

        /// <summary>
        /// POST /acme/acct/{id}/orders: the orders of the account this server
        /// remembers (RFC 8555, section 7.1.2.1).
        /// </summary>
        private HTTPResponse ACMEOrders(HTTPRequest  Request,
                                        ACMERequest  JWS,
                                        String       Id)
        {

            var account = OwnAccount(JWS, Id);
            var now     = State.Now;

            return ACMEJSONResponse(Request, HTTPStatusCode.OK,
                                    new JObject(new JProperty("orders", new JArray(State.OrdersOf(account).
                                                                                       Where (order => order.StatusAt(now) is "pending" or "ready" or "valid").
                                                                                       Select(order => $"{JWS.Base}/order/{order.Id}")))));

        }

        /// <summary>
        /// The account a request is about, which must be the one that signed it.
        /// </summary>
        private static ACMEAccount OwnAccount(ACMERequest  JWS,
                                              String       Id)

            => JWS.Account!.Id == Id
                   ? JWS.Account
                   : throw new ACMEProblem(403, "unauthorized", "An account is asked about by its own key only.");

        #endregion

        #region (private) ACMEKeyChange(Request, JWS)

        /// <summary>
        /// POST /acme/key-change: a new key for the account (RFC 8555, section
        /// 7.3.5) - a JWS signed by it inside one signed by the old key.
        /// </summary>
        private HTTPResponse ACMEKeyChange(HTTPRequest  Request,
                                           ACMERequest  JWS)
        {

            var account  = JWS.Account!;

            var inner    = ACMEJWS.Parse(JWS.JWS.Payload ?? throw new ACMEProblem(400, "malformed", "A new key is sent as a JWS signed by it."));

            if (inner.JWK is null)
                throw new ACMEProblem(400, "malformed", "The inner JWS of a key change has the new key as its \"jwk\".");

            if (inner.URL != JWS.JWS.URL)
                throw new ACMEProblem(400, "malformed", "The inner JWS of a key change is for the URL the outer one is for.");

            if (inner.Nonce is not null)
                throw new ACMEProblem(400, "malformed", "The inner JWS of a key change has no nonce.");

            ACMEJWS.Check(inner.JWK);

            if (!inner.SignedBy(inner.JWK))
                throw new ACMEProblem(400, "malformed", "The inner JWS of a key change is not signed by the new key.");

            if (inner.Payload?["account"]?.Type != JTokenType.String || inner.Payload.Value<String>("account") != AccountURL(account, JWS.Base))
                throw new ACMEProblem(400, "malformed", "The inner JWS of a key change names the account it is for.");

            if (inner.Payload["oldKey"] is not JObject oldKey || ACMEJWS.Thumbprint(oldKey) != account.Thumbprint)
                throw new ACMEProblem(400, "malformed", "The inner JWS of a key change names the old key of the account as \"oldKey\".");

            var thumbprint = ACMEJWS.Thumbprint(inner.JWK);

            if (State.AccountByThumbprint(thumbprint) is ACMEAccount other)
                throw new ACMEProblem(409, "conflict", "The new key is the key of an account already.") { Location = AccountURL(other, JWS.Base) };

            if (!State.TryChange(account, one => { one.JWK = inner.JWK; one.Thumbprint = thumbprint; }, out var error))
                throw new ACMEProblem(500, "serverInternal", error);

            Log.Notice($"ACME: the account '{account.Id}'{ContactsOf(account)} has a new key.", "pki", "acme", "security");

            return ACMEJSONResponse(Request, HTTPStatusCode.OK, AccountJSON(account, JWS.Base), AccountURL(account, JWS.Base));

        }

        #endregion

        #region (private) ACMENewOrder(Request, JWS)

        /// <summary>
        /// POST /acme/new-order: an order for names (RFC 8555, section 7.4),
        /// with an authorization for each that is not proven for the account
        /// already.
        /// </summary>
        private HTTPResponse ACMENewOrder(HTTPRequest  Request,
                                          ACMERequest  JWS)
        {

            var settings  = Settings;
            var account   = JWS.Account!;
            var payload   = JWS.JWS.Payload ?? throw new ACMEProblem(400, "malformed", "An order is placed with a payload: {\"identifiers\"}.");
            var now       = State.Now;

            if (payload["notBefore"] is not null || payload["notAfter"] is not null)
                throw new ACMEProblem(400, "malformed", "How long a certificate holds is what its profile says: an order names no \"notBefore\" and no \"notAfter\".");

            #region The profile

            String? profileName = null;

            if (payload["profile"] is JToken profileToken && profileToken.Type != JTokenType.Null)
            {

                if (profileToken.Type != JTokenType.String)
                    throw new ACMEProblem(400, "malformed", "\"profile\" is the name of a profile.");

                profileName = profileToken.Value<String>();

            }

            var profile = settings.For(profileName)
                              ?? throw new ACMEProblem(400, "invalidProfile",
                                                       profileName is null
                                                           ? $"An order here names its profile: {String.Join(", ", settings.Profiles.Keys)}."
                                                           : $"'{profileName}' is no profile here: {String.Join(", ", settings.Profiles.Keys)}.");

            // The profile chosen for an order that names none is associated
            // with it, and the order says so (draft-ietf-acme-profiles-03,
            // section 4) - where it has a name: the default has none.
            profileName ??= settings.Profiles.FirstOrDefault(named => ReferenceEquals(named.Value, profile)).Key;

            #endregion

            #region The names

            if (payload["identifiers"] is not JArray identifiersJSON || identifiersJSON.Count == 0)
                throw new ACMEProblem(400, "malformed", "An order names at least one identifier: [{\"type\": \"dns\", \"value\": \"...\"}].");

            if (identifiersJSON.Count > MaxACMEIdentifiers)
                throw new ACMEProblem(400, "rejectedIdentifier", $"An order names {MaxACMEIdentifiers} identifiers at most.");

            var identifiers = new List<ACMEIdentifier>();
            var problems    = new List<(ACMEProblem Problem, String Type, String Value)>();

            foreach (var entry in identifiersJSON)
            {

                if (entry is not JObject identifierJSON || identifierJSON["type"]?.Type != JTokenType.String || identifierJSON["value"]?.Type != JTokenType.String)
                    throw new ACMEProblem(400, "malformed", "An identifier is {\"type\", \"value\"}.");

                try
                {

                    var identifier = Identifier(identifierJSON.Value<String>("type")!, identifierJSON.Value<String>("value")!, settings);

                    if (!identifiers.Contains(identifier))
                        identifiers.Add(identifier);

                }
                catch (ACMEProblem problem)
                {
                    problems.Add((problem, identifierJSON.Value<String>("type")!, identifierJSON.Value<String>("value")!));
                }

            }

            if (problems.Count == 1)
                throw problems[0].Problem;

            // Of several identifiers refused, a subproblem each, which names
            // it as the order did: what a client needs to order again without
            // them (RFC 8555, section 6.7.1).
            if (problems.Count > 1)
                throw new ACMEProblem(400, problems.All(problem => problem.Problem.Type == problems[0].Problem.Type) ? problems[0].Problem.Type : "rejectedIdentifier",
                                      $"{problems.Count} of the identifiers are refused: {String.Join(" ", problems.Select(problem => problem.Problem.Message))}") {
                          More = new JObject(new JProperty("subproblems", new JArray(problems.Select(problem => new JObject(
                                                                                      new JProperty("type",        $"urn:ietf:params:acme:error:{problem.Problem.Type}"),
                                                                                      new JProperty("detail",      problem.Problem.Message),
                                                                                      new JProperty("identifier",  new JObject(new JProperty("type",  problem.Type),
                                                                                                                               new JProperty("value", problem.Value))))))))
                      };

            #endregion

            #region The certificate it replaces (RFC 9773)

            String? replaces           = null;
            String? replacesIdentifier = null;

            if (payload["replaces"] is JToken replacesToken && replacesToken.Type != JTokenType.Null)
            {

                var replaced = replacesToken.Type == JTokenType.String
                                   ? CertificateOfARIIdentifier(replacesToken.Value<String>()!)
                                   : null;

                if (replaced is null)
                    throw new ACMEProblem(400, "malformed", $"\"replaces\" names no certificate of this server.");

                if (State.Issued(replaced.Id)?.AccountId != account.Id)
                    throw new ACMEProblem(403, "unauthorized", "\"replaces\" names a certificate this account was not signed.");

                // RFC 9773, section 5: they share a name at least.
                if (!identifiers.Any(identifier => replaced.Names.Contains(identifier.Value, StringComparer.OrdinalIgnoreCase)))
                    throw new ACMEProblem(400, "malformed", $"\"replaces\" names a certificate of {String.Join(", ", replaced.Names)}, none of which the order is for.");

                // Replaced already, or about to be by an order that is not
                // invalid.
                if (State.IsReplaced(replaced.Id) || State.IsBeingReplaced(replaced.Id))
                    throw new ACMEProblem(409, "alreadyReplaced", $"The certificate '{replaced.CommonName}' ({replaced.Id}) was replaced already, or is by another order.");

                replaces           = replaced.Id;
                replacesIdentifier = replacesToken.Value<String>();

            }

            #endregion

            if (State.PendingOrdersOf(account) >= ACMEState.MaxPendingOrders)
                throw new ACMEProblem(429, "rateLimited", $"An account has {ACMEState.MaxPendingOrders} orders pending at most: finish or forget some first.");

            // RFC 8555, section 6.6: beyond the limit of new orders, the
            // problem "rateLimited", with when the next may be placed.
            if (settings.NewOrdersPerAccount is ACMERateLimit limit &&
                !State.TryCountNewOrder(account, limit, out var retryAfter))
            {
                throw new ACMEProblem(429, "rateLimited", $"An account places {limit.Count} new orders within {limit.InWords} at most: the next one in {Math.Max(1, (Int64) Math.Ceiling(retryAfter.TotalSeconds))} seconds.") {
                          RetryAfter = retryAfter
                      };
            }

            var order = new ACMEOrder(ACMEState.NewId(), account, identifiers, profileName, profile, replaces, now + ACMEState.OrderLifetime) {
                            ReplacesIdentifier = replacesIdentifier
                        };

            foreach (var identifier in identifiers)
            {

                if (State.ValidAuthorization(account, identifier) is ACMEAuthorization proven)
                {
                    order.Authorizations.Add(proven);
                    continue;
                }

                var authorization = new ACMEAuthorization(ACMEState.NewId(), account, identifier, now + ACMEState.OrderLifetime);

                // As Let's Encrypt: no http-01 for a wildcard, no dns-01 for an
                // address - RFC 8738, section 7.
                if (settings.Challenges.Contains("http-01") && !identifier.IsWildcard)
                    authorization.Challenges.Add(new ACMEChallenge(ACMEState.NewId(), authorization, "http-01", NewToken()));

                if (settings.Challenges.Contains("dns-01") && identifier.Type == "dns")
                    authorization.Challenges.Add(new ACMEChallenge(ACMEState.NewId(), authorization, "dns-01", NewToken()));

                // tls-alpn-01 MUST NOT prove a wildcard (RFC 8737, section 3);
                // an address it does, by its reverse name (RFC 8738, section 6).
                if (settings.Challenges.Contains("tls-alpn-01") && !identifier.IsWildcard)
                    authorization.Challenges.Add(new ACMEChallenge(ACMEState.NewId(), authorization, "tls-alpn-01", NewToken()));

                order.Authorizations.Add(authorization);

            }

            State.Add(order);

            Log.Info($"ACME: the account '{account.Id}' ordered a {Issuer.InWords(profile)} for {String.Join(", ", identifiers.Select(identifier => identifier.Value))}" +
                     $"{(profileName is null ? "" : $" as '{profileName}'")}{(replaces is null ? "" : $", replacing {replaces}")}.",
                     "pki", "acme");

            return ACMEJSONResponse(Request, HTTPStatusCode.Created, OrderJSON(order, JWS.Base), $"{JWS.Base}/order/{order.Id}");

        }

        /// <summary>
        /// A name of an order, as the server writes it - or why it is none it
        /// signs for.
        /// </summary>
        private static ACMEIdentifier Identifier(String        Type,
                                                 String        Value,
                                                 ACMEServerSettings  Settings)
        {

            ACMEIdentifier identifier;

            switch (Type)
            {

                case "dns":
                {

                    var name = Value.Trim().TrimEnd('.').ToLowerInvariant();

                    if (IPAddress.TryParse(name, out _))
                        throw new ACMEProblem(400, "malformed", $"'{Value}' is an address, which is of the type \"ip\" (RFC 8738).");

                    var proven = name.StartsWith("*.", StringComparison.Ordinal) ? name[2..] : name;

                    if (proven.Length == 0 || proven.Contains('*') || proven.Contains('@') || proven.Contains("://") || proven.Contains('_') ||
                        !ACMENames.IsValid(proven, out _))
                    {
                        throw new ACMEProblem(400, "rejectedIdentifier", $"'{Value}' is no host name.");
                    }

                    // RFC 8555, section 7.1.4: an "xn--" label is an A-label of
                    // RFC 5890, which Punycode turns into a U-label and back.
                    foreach (var label in proven.Split('.').Where(label => label.StartsWith("xn--", StringComparison.OrdinalIgnoreCase)))
                    {

                        Boolean aLabel;

                        try
                        {
                            var idn = new System.Globalization.IdnMapping();
                            aLabel  = idn.GetAscii(idn.GetUnicode(label)).Equals(label, StringComparison.OrdinalIgnoreCase);
                        }
                        catch (ArgumentException)
                        {
                            aLabel  = false;
                        }

                        if (!aLabel)
                            throw new ACMEProblem(400, "rejectedIdentifier", $"'{label}' of '{Value}' is no A-label of an internationalized name.");

                    }

                    identifier = new ACMEIdentifier("dns", name);

                    if (identifier.IsWildcard && !Settings.Challenges.Contains("dns-01"))
                        throw new ACMEProblem(400, "rejectedIdentifier", $"A wildcard - '{Value}' - is proven by dns-01, which is not offered here.");

                    if (!identifier.IsWildcard && !Settings.Challenges.Any(challenge => challenge is "http-01" or "dns-01" or "tls-alpn-01"))
                        throw new ACMEProblem(400, "rejectedIdentifier", $"'{Value}' cannot be proven here.");

                    break;

                }

                case "ip":
                {

                    if (!IPAddress.TryParse(Value.Trim(), out var address) || Value.Contains('/') || Value.Contains('%'))
                        throw new ACMEProblem(400, "malformed", $"'{Value}' is no address.");

                    // RFC 8738, section 3: an address of IPv4 in dotted decimal,
                    // four numbers without leading zeros - not "010.0.0.1",
                    // which IPAddress reads as octal, nor "127.1" or "0x7f.0.0.1".
                    if (!Value.Trim().Contains(':') &&
                        !System.Text.RegularExpressions.Regex.IsMatch(Value.Trim(), @"^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$"))
                    {
                        throw new ACMEProblem(400, "malformed", $"'{Value}' is no address of IPv4 in dotted decimal (RFC 8738, section 3).");
                    }

                    if (address.IsIPv4MappedToIPv6)
                        address = address.MapToIPv4();

                    identifier = new ACMEIdentifier("ip", address.ToString());

                    // RFC 8738, section 7: an address by http-01, or by
                    // tls-alpn-01 and its reverse name (section 6) - never by
                    // dns-01.
                    if (!Settings.Challenges.Contains("http-01") && !Settings.Challenges.Contains("tls-alpn-01"))
                        throw new ACMEProblem(400, "rejectedIdentifier", $"An address - '{Value}' - is proven by http-01 or tls-alpn-01, neither of which is offered here.");

                    break;

                }

                default:
                    throw new ACMEProblem(400, "unsupportedIdentifier", $"'{Type}' is no type of identifier this server signs: \"dns\" and \"ip\".");

            }

            if (!Settings.Allows(identifier.Type, identifier.Proven))
                throw new ACMEProblem(400, "rejectedIdentifier", $"'{identifier.Value}' is no name this server signs for over ACME.");

            return identifier;

        }

        private static String NewToken()
            => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

        #endregion

        #region (private) ACMEGetOrder(Request, JWS, Id)

        /// <summary>
        /// POST /acme/order/{id}: an order as it stands (RFC 8555, section 7.1.3).
        /// </summary>
        private HTTPResponse ACMEGetOrder(HTTPRequest  Request,
                                          ACMERequest  JWS,
                                          String       Id)
        {

            var order = OwnOrder(JWS, Id);

            return ACMEJSONResponse(Request, HTTPStatusCode.OK, OrderJSON(order, JWS.Base), $"{JWS.Base}/order/{order.Id}");

        }

        private ACMEOrder OwnOrder(ACMERequest  JWS,
                                   String       Id)

            => State.Order(Id) is ACMEOrder order
                   ? order.Account == JWS.Account
                         ? order
                         : throw new ACMEProblem(403, "unauthorized", "The order is another account's.")
                   : throw new ACMEProblem(404, "malformed", $"There is no order '{Id}'.");

        #endregion

        #region (private) ACMEAuthz(Request, JWS, Id)

        /// <summary>
        /// POST /acme/authz/{id}: an authorization as it stands (RFC 8555,
        /// section 7.5) - and with {"status": "deactivated"}, given up (section
        /// 7.5.2).
        /// </summary>
        private HTTPResponse ACMEAuthz(HTTPRequest  Request,
                                       ACMERequest  JWS,
                                       String       Id)
        {

            var authorization = State.Authorization(Id) is ACMEAuthorization found
                                    ? found.Account == JWS.Account
                                          ? found
                                          : throw new ACMEProblem(403, "unauthorized", "The authorization is another account's.")
                                    : throw new ACMEProblem(404, "malformed", $"There is no authorization '{Id}'.");

            if (JWS.JWS.Payload is JObject payload && payload["status"] is JToken status && status.Type != JTokenType.Null)
            {

                if (status.Type != JTokenType.String || status.Value<String>() != "deactivated")
                    throw new ACMEProblem(400, "malformed", "The one status an authorization is given is \"deactivated\".");

                lock (State.Gate)
                {

                    if (authorization.StatusAt(State.Now) is not ("pending" or "valid"))
                        throw new ACMEProblem(400, "malformed", $"The authorization is {authorization.StatusAt(State.Now)}, and is deactivated no more.");

                    authorization.Status = "deactivated";

                }

            }

            return ACMEJSONResponse(Request, HTTPStatusCode.OK, AuthorizationJSON(authorization, JWS.Base));

        }

        #endregion

        #region (private) ACMEChallenge(Request, JWS, Id)

        /// <summary>
        /// POST /acme/chall/{id}: a challenge as it stands - and with a payload,
        /// "{}", looked at now (RFC 8555, section 7.5.1): in the background, as
        /// it takes a moment, while the client asks again.
        /// </summary>
        private HTTPResponse ACMEChallenge(HTTPRequest  Request,
                                           ACMERequest  JWS,
                                           String       Id)
        {

            var challenge = State.Challenge(Id) is ACMEChallenge found
                                ? found.Authorization.Account == JWS.Account
                                      ? found
                                      : throw new ACMEProblem(403, "unauthorized", "The challenge is another account's.")
                                : throw new ACMEProblem(404, "malformed", $"There is no challenge '{Id}'.");

            var start = false;

            if (JWS.JWS.Payload is not null)
            {
                lock (State.Gate)
                {
                    if (challenge.Status == "pending" && challenge.Authorization.StatusAt(State.Now) == "pending")
                    {
                        challenge.Status = "processing";
                        start            = true;
                    }
                }
            }

            if (start)
            {

                var keyAuthorization = $"{challenge.Token}.{JWS.Account!.Thumbprint}";
                var port             = Settings.HTTP01Port;
                var httpsPort        = Settings.HTTP01HTTPSPort;
                var alpnPort         = Settings.TLSALPN01Port;

                _ = Task.Run(() => ValidateACMEChallenge(challenge, keyAuthorization, port, httpsPort, alpnPort));

            }

            return ACMEJSONResponse(Request, HTTPStatusCode.OK, ChallengeJSON(challenge, JWS.Base), null,
                                    $"<{JWS.Base}/authz/{challenge.Authorization.Id}>;rel=\"up\"");

        }

        /// <summary>
        /// Look at a challenge, and say what was found: the authorization valid
        /// with it, or invalid.
        /// </summary>
        private async Task ValidateACMEChallenge(ACMEChallenge  Challenge,
                                                 String         KeyAuthorization,
                                                 UInt16         HTTP01Port,
                                                 UInt16         HTTPSPort,
                                                 UInt16         TLSALPN01Port)
        {

            ACMEProblem? problem;

            try
            {
                problem = await Validator.ValidateAsync(Challenge.Type,
                                                                Challenge.Authorization.Identifier,
                                                                Challenge.Token,
                                                                KeyAuthorization,
                                                                HTTP01Port,
                                                                HTTPSPort,
                                                                TLSALPN01Port);
            }
            catch (Exception e)
            {
                problem = new ACMEProblem(500, "serverInternal", $"{Challenge.Type} could not be looked at: {e.Message}");
            }

            var now            = State.Now;
            var authorization  = Challenge.Authorization;

            lock (State.Gate)
            {

                Challenge.Status     = problem is null ? "valid" : "invalid";
                Challenge.Validated  = problem is null ? now : null;
                Challenge.Error      = problem;

                if (authorization.Status == "pending")
                {
                    authorization.Status   = Challenge.Status;
                    if (problem is null)
                        authorization.Expires = now + ACMEState.AuthorizationLifetime;
                }

            }

            if (problem is null)
                Log.Info($"ACME: the account '{authorization.Account.Id}' proved '{authorization.Identifier.Value}' by {Challenge.Type}.", "pki", "acme");
            else
                Log.Info($"ACME: the account '{authorization.Account.Id}' did not prove '{authorization.Identifier.Value}' by {Challenge.Type}: {problem.Message}", "pki", "acme");

        }

        #endregion

        #region (private) ACMEFinalizeAsync(Request, JWS, Id)

        /// <summary>
        /// POST /acme/finalize/{id}: where the server checks CAA, the CAA records
        /// of every name of a ready order are looked at first, right before it
        /// is signed for (RFC 8659, section 3) - an authorization may be weeks
        /// old. Where they forbid it, the order is invalid with the problem
        /// "caa" (RFC 8555, section 6.7), a subproblem for each name of
        /// several; then the CSR is signed as ever.
        /// </summary>
        private async Task<HTTPResponse> ACMEFinalizeAsync(HTTPRequest  Request,
                                                           ACMERequest  JWS,
                                                           String       Id)
        {

            var settings = Settings;
            var order    = OwnOrder(JWS, Id);

            String status;

            lock (State.Gate)
                status = order.StatusAt(State.Now);

            if (settings.ChecksCAA && status == "ready")
            {

                var problems = new List<(ACMEProblem Problem, ACMEIdentifier Identifier)>();

                foreach (var identifier in order.Identifiers)
                    if (await Validator.CheckCAAAsync(identifier, settings.CAAIdentities) is ACMEProblem problem)
                        problems.Add((problem, identifier));

                if (problems.Count > 0)
                {

                    var refused = problems.Count == 1
                                      ? problems[0].Problem
                                      : new ACMEProblem(403, problems.All(problem => problem.Problem.Type == problems[0].Problem.Type) ? problems[0].Problem.Type : "caa",
                                                        $"{problems.Count} of the names are not signed for: {String.Join(" ", problems.Select(problem => problem.Problem.Message))}") {
                                            More = new JObject(new JProperty("subproblems", new JArray(problems.Select(problem => new JObject(
                                                                                                        new JProperty("type",        $"urn:ietf:params:acme:error:{problem.Problem.Type}"),
                                                                                                        new JProperty("detail",      problem.Problem.Message),
                                                                                                        new JProperty("identifier",  problem.Identifier.ToJSON()))))))
                                        };

                    lock (State.Gate)
                    {
                        if (order.CertificateId is null && order.StatusAt(State.Now) == "ready")
                            order.Error = refused;
                    }

                    Log.Info($"ACME: the order '{order.Id}' of the account '{order.Account.Id}' is not signed for by CAA: {refused.Message}", "pki", "acme");

                    throw refused;

                }

            }

            return ACMEFinalize(Request, JWS, Id);

        }

        #endregion

        #region (private) ACMEFinalize(Request, JWS, Id)

        /// <summary>
        /// POST /acme/finalize/{id}: the CSR of an order whose names are all
        /// proven, signed at once (RFC 8555, section 7.4).
        /// </summary>
        private HTTPResponse ACMEFinalize(HTTPRequest  Request,
                                          ACMERequest  JWS,
                                          String       Id)
        {

            var order    = OwnOrder(JWS, Id);
            var account  = JWS.Account!;
            var payload  = JWS.JWS.Payload ?? throw new ACMEProblem(400, "malformed", "An order is finalized with its CSR: {\"csr\"}.");

            lock (State.Gate)
            {

                var status = order.StatusAt(State.Now);

                if (status != "ready")
                    throw new ACMEProblem(403, "orderNotReady", status == "pending"
                                                                    ? "The order is pending: not every name of it is proven yet."
                                                                    : $"The order is {status}, and is finalized no more.");

                #region The CSR: its signature, its names, its key

                if (payload["csr"]?.Type != JTokenType.String)
                    throw new ACMEProblem(400, "malformed", "\"csr\" is the DER of a CSR, base64url.");

                Byte[]              der;
                CertificateRequest  csr;

                try
                {
                    der = ACMEJWS.Base64UrlDecode(payload.Value<String>("csr")!);
                    csr = CertificateRequest.LoadSigningRequest(der, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
                }
                // A key on a curve .NET does not know - and with CNG a point
                // off its curve - is a PlatformNotSupportedException.
                catch (Exception e) when (e is FormatException or CryptographicException or PlatformNotSupportedException)
                {
                    throw new ACMEProblem(400, "badCSR", "\"csr\" is no CSR whose signature holds.");
                }

                var sanNames  = new List<String>();
                var others    = false;

                foreach (var extension in csr.CertificateExtensions.Where(extension => extension.Oid?.Value == "2.5.29.17"))
                {

                    var san = extension as X509SubjectAlternativeNameExtension
                                  ?? new X509SubjectAlternativeNameExtension(extension.RawData, extension.Critical);

                    sanNames.AddRange(san.EnumerateDnsNames().Select(name => name.TrimEnd('.').ToLowerInvariant()));
                    sanNames.AddRange(san.EnumerateIPAddresses().Select(address => (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString()));

                    others |= ACMENames.Of([ san ]).Count > san.EnumerateDnsNames().Count() + san.EnumerateIPAddresses().Count();

                }

                if (others)
                    throw new ACMEProblem(400, "badCSR", "The CSR asks for names other than host names and addresses, which nobody proved.");

                var commonName = csr.SubjectName.EnumerateRelativeDistinguishedNames().
                                     Where (rdn => rdn.GetSingleElementType().Value == "2.5.4.3").
                                     Select(rdn => rdn.GetSingleElementValue()).
                                     FirstOrDefault()?.TrimEnd('.');

                // A common name of the empty string is none: RFC 5280 has one
                // of a character at least, and Boulder reads "" as none. So
                // win-acme sends it in a CSR of addresses alone.
                if (commonName?.Length == 0)
                    commonName = null;

                var asked      = new HashSet<String>(sanNames, StringComparer.OrdinalIgnoreCase);

                if (commonName is not null)
                    asked.Add(IPAddress.TryParse(commonName, out var address) ? address.ToString() : commonName.ToLowerInvariant());

                var ordered    = new HashSet<String>(order.Identifiers.Select(identifier => identifier.Value), StringComparer.OrdinalIgnoreCase);

                if (!asked.SetEquals(ordered))
                    throw new ACMEProblem(400, "badCSR", $"The CSR asks for {String.Join(", ", asked.Order())}, and the order is for {String.Join(", ", ordered.Order())}.");

                // RFC 8555, section 11.1: the key of no account - this one's
                // or any other's.
                if (ACMEJWS.JWKOf(csr.PublicKey) is JObject csrKey &&
                    (ACMEJWS.Thumbprint(csrKey) == account.Thumbprint || State.AccountByThumbprint(ACMEJWS.Thumbprint(csrKey)) is not null))
                {
                    throw new ACMEProblem(400, "badCSR", "The key of a certificate is not the key of an account (RFC 8555, section 11.1).");
                }

                #endregion

                if (Issuer.WhyNot(order.Profile) is String problem)
                    throw new ACMEProblem(500, "serverInternal", $"The CA of ACME signs nothing: {problem}");

                var names  = order.Identifiers.Select(identifier => identifier.Value).ToList();

                // A common name has 64 characters at most (RFC 5280,
                // ub-common-name), and is no more than a courtesy.
                var cn     = commonName is not null && commonName.Length <= 64
                                 ? commonName
                                 : names.FirstOrDefault(name => !name.StartsWith("*.", StringComparison.Ordinal) && name.Length <= 64)
                                       ?? names.FirstOrDefault(name => name.Length <= 64)
                                       ?? names[0][..64];

                if (!Issuer.TryIssue(order.Profile, der, cn, names, $"ACME account {account.Id}",
                                     out var certificate, out var error, out var notSaved))
                {
                    throw notSaved
                              ? new ACMEProblem(500, "serverInternal", error)
                              : new ACMEProblem(400, "badCSR", error);
                }

                if (!State.TryRecord(new ACMEIssued(certificate.Id, account.Id, State.Now, order.Replaces), out error))
                    Log.Warning($"ACME: the {certificate.InWords} '{certificate.CommonName}' ({certificate.Id}) was signed, and is not remembered as the account's: {error}", "pki", "acme");

                order.CertificateId = certificate.Id;

                Log.Notice($"ACME: the account '{account.Id}'{ContactsOf(account)} was signed the {certificate.InWords} '{certificate.CommonName}' ({certificate.Id}) " +
                           $"for {String.Join(", ", names)} below '{Issuer.NameOf(order.Profile)}', valid until {certificate.NotAfter:u}" +
                           $"{(order.Replaces is null ? "" : $", replacing {order.Replaces}")}.",
                           "pki", "acme", "security");

            }

            return ACMEJSONResponse(Request, HTTPStatusCode.OK, OrderJSON(order, JWS.Base), $"{JWS.Base}/order/{order.Id}");

        }

        #endregion

        #region (private) ACMECertificate(Request, JWS, Id)

        /// <summary>
        /// POST /acme/cert/{id}: the certificate, and the sub-CAs above it - not
        /// the root, which a client knows already or is not to learn here (RFC
        /// 8555, section 7.4.2) - with a Link rel="alternate" to each other
        /// chain, through a cross certificate of its issuer; and
        /// /acme/cert/{id}/alternate/{n}, the n-th of these, which links up
        /// to the default as an alternate of its own.
        /// </summary>
        private HTTPResponse ACMECertificate(HTTPRequest  Request,
                                             ACMERequest  JWS,
                                             String       Id,
                                             String?      Alternate = null)
        {

            var id      = Normalized(Id);
            var issued  = State.Issued(id)
                              ?? throw new ACMEProblem(404, "malformed", $"There is no certificate '{Id}' of ACME.");

            if (issued.AccountId != JWS.Account!.Id)
                throw new ACMEProblem(403, "unauthorized", "The certificate is another account's.");

            var pem         = Issuer.ChainPEM(id)
                                  ?? throw new ACMEProblem(404, "malformed", $"The certificate '{Id}' is not with its issuer any more.");

            var alternates  = Issuer.AlternateChainsPEM(id);
            var links       = new List<String>();

            if (Alternate is not null)
            {

                if (!Int32.TryParse(Alternate, out var n) || n < 1 || n > alternates.Count)
                    throw new ACMEProblem(404, "malformed", $"The certificate '{Id}' has no other chain '{Alternate}'.");

                pem = alternates[n - 1];

                links.Add($"<{JWS.Base}/cert/{id}>;rel=\"alternate\"");
                links.AddRange(Enumerable.Range(1, alternates.Count).Where(other => other != n).Select(other => $"<{JWS.Base}/cert/{id}/alternate/{other}>;rel=\"alternate\""));

            }

            else
                links.AddRange(Enumerable.Range(1, alternates.Count).Select(other => $"<{JWS.Base}/cert/{id}/alternate/{other}>;rel=\"alternate\""));

            var response    = new HTTPResponse.Builder(Request) {
                                  HTTPStatusCode  = HTTPStatusCode.OK,
                                  ContentType     = PEMChainContentType,
                                  Content         = Encoding.ASCII.GetBytes(pem)
                              };

            return WithACMEHeaders(response, Request, links.Count > 0 ? String.Join(", ", links) : null).AsImmutable;

        }

        #endregion

        #region (private) ACMERevoke(Request, JWS)

        /// <summary>
        /// POST /acme/revoke-cert: a certificate revoked (RFC 8555, section 7.6)
        /// - signed by the account it was signed for, by an account that proved
        /// every name of it, or with the key of the certificate itself.
        /// </summary>
        private HTTPResponse ACMERevoke(HTTPRequest  Request,
                                        ACMERequest  JWS)
        {

            var payload = JWS.JWS.Payload ?? throw new ACMEProblem(400, "malformed", "A certificate is revoked with a payload: {\"certificate\", \"reason\"}.");

            if (payload["certificate"]?.Type != JTokenType.String)
                throw new ACMEProblem(400, "malformed", "\"certificate\" is the DER of the certificate, base64url.");

            X509Certificate2 x509;

            try
            {
                x509 = X509CertificateLoader.LoadCertificate(ACMEJWS.Base64UrlDecode(payload.Value<String>("certificate")!));
            }
            catch (Exception e) when (e is FormatException or CryptographicException)
            {
                throw new ACMEProblem(400, "malformed", "\"certificate\" is no certificate.");
            }

            using (x509)
            {

                var id          = Normalized(x509.GetCertHashString(HashAlgorithmName.SHA256));
                var certificate = Issuer.Get(id)
                                      ?? throw new ACMEProblem(404, "malformed", "The certificate is none of this server's.");

                if (certificate.IsCA)
                    throw new ACMEProblem(403, "unauthorized", "A CA is not revoked over ACME.");

                #region Who may: the account, one that proved every name, or the key of the certificate

                String revokedBy;

                if (JWS.Account is ACMEAccount account)
                {

                    var owner     = State.Issued(id)?.AccountId == account.Id;

                    var allProven = !owner &&
                                    ACMENames.Of(x509).Count > 0 &&
                                    ACMENames.Of(x509).All(name => State.ValidAuthorization(account,
                                                                              new ACMEIdentifier(IPAddress.TryParse(name, out _) ? "ip" : "dns", name.ToLowerInvariant())) is not null);

                    if (!owner && !allProven)
                        throw new ACMEProblem(403, "unauthorized", "The certificate was signed for another account, and this one proved not every name of it.");

                    revokedBy = $"ACME account {account.Id}";

                }

                else
                {

                    if (!ACMEJWS.SameKey(JWS.JWS.JWK!, x509))
                        throw new ACMEProblem(403, "unauthorized", "The key that signed is not the key of the certificate.");

                    revokedBy = "ACME, with the key of the certificate";

                }

                #endregion

                var reasonToken = payload["reason"];
                // An integer beyond 32 bits is no reason either, rather than an
                // overflow and a 500.
                var reason      = reasonToken is null || reasonToken.Type == JTokenType.Null
                                      ? 0
                                      : reasonToken is JValue { Type: JTokenType.Integer, Value: Int64 code } && code is >= 0 and <= Int32.MaxValue
                                            ? (Int32) code
                                            : -1;

                if (!ACMERevocationReasons.Contains(reason))
                    throw new ACMEProblem(400, "badRevocationReason", $"A certificate is revoked over ACME for one of the reasons {String.Join(", ", ACMERevocationReasons)} of RFC 5280.");

                if (certificate.RevokedAt is not null)
                    throw new ACMEProblem(400, "alreadyRevoked", $"The certificate was revoked already, on {certificate.RevokedAt:u}.");

                if (!Issuer.TryRevoke(id, reason, revokedBy,
                                      out var revoked, out var error, out var warning, out var notSaved))
                {
                    throw new ACMEProblem(notSaved ? 500 : 400, notSaved ? "serverInternal" : "malformed", error);
                }

                if (warning is not null)
                    Log.Warning($"ACME: {warning}", "pki", "acme", "security");

                Log.Notice($"{revokedBy} revoked the {revoked.InWords} '{revoked.CommonName}' ({revoked.Id}) for {ReasonInWords(reason)}.",
                           "pki", "acme", "security");

            }

            return WithACMEHeaders(new HTTPResponse.Builder(Request) {
                                       HTTPStatusCode  = HTTPStatusCode.OK
                                   }, Request).AsImmutable;

        }

        #endregion

        #region (private) ACMERenewalInfo(Request)

        /// <summary>
        /// GET /acme/renewal-info/{id}: when a certificate of this server should be
        /// renewed (RFC 9773) - in the last third of its life, and at once where
        /// it was revoked.
        /// </summary>
        private Task<HTTPResponse> ACMERenewalInfo(HTTPRequest Request)
        {

            if (!Settings.Enabled)
                return Task.FromResult(ACMEProblemResponse(Request, NoACME()));

            var certificate = CertificateOfARIIdentifier(IdOfACME(Request));

            if (certificate is null)
                return Task.FromResult(ACMEProblemResponse(Request, new ACMEProblem(404, "malformed", $"'{IdOfACME(Request)}' names no certificate of this server.")));

            var now           = State.Now;
            var lifetime      = certificate.NotAfter - certificate.NotBefore;

            var (start, end)  = certificate.RevokedAt is not null
                                    ? (now.AddHours(-2), now.AddHours(-1))
                                    : (certificate.NotAfter - lifetime / 3, certificate.NotAfter - lifetime / 6);

            var json          = new JObject(
                                    new JProperty("suggestedWindow", new JObject(
                                        new JProperty("start", start.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ")),
                                        new JProperty("end",   end.  UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ"))
                                    ))
                                );

            return Task.FromResult(WithACMEHeaders(new HTTPResponse.Builder(Request) {
                                                       HTTPStatusCode  = HTTPStatusCode.OK,
                                                       ContentType     = HTTPContentType.Application.JSON_UTF8,
                                                       Content         = Encoding.UTF8.GetBytes(json.ToString(Formatting.None))
                                                   }.Set("Retry-After", ((Int32) RenewalInfoRetryAfter.TotalSeconds).ToString()), Request).AsImmutable);

        }

        /// <summary>
        /// The certificate of the issuer an identifier of RFC 9773, section 4.1,
        /// names: the key identifier of its CA and its serial number, both
        /// base64url, with a dot between them - or null.
        /// </summary>
        private ACMEIssuedCertificate? CertificateOfARIIdentifier(String Identifier)
        {

            var parts = Identifier.Split('.');

            if (parts.Length != 2)
                return null;

            Byte[] keyIdentifier, serial;

            try
            {
                keyIdentifier = ACMEJWS.Base64UrlDecode(parts[0]);
                serial        = ACMEJWS.Base64UrlDecode(parts[1]);
            }
            catch (FormatException)
            {
                return null;
            }

            return Issuer.BySerialNumber(serial, keyIdentifier) is ACMEIssuedCertificate certificate && !certificate.IsCA
                       ? certificate
                       : null;

        }

        #endregion


        #region (private) ACMEHandle(Request, Key, Handler)

        /// <summary>
        /// What a request of ACME is signed with: the key of a new account, the
        /// account's, or either - to revoke a certificate.
        /// </summary>
        private enum ACMEKey
        {
            JWK,
            Account,
            Either
        }

        /// <summary>
        /// A request of ACME, checked: its JWS, the account that signed it,
        /// where one did, and where the ACME server is as the client sees it.
        /// </summary>
        private sealed record ACMERequest(ACMEJWS       JWS,
                                          ACMEAccount?  Account,
                                          String        Base);

        private async Task<HTTPResponse> ACMEHandleAsync(HTTPRequest                                         Request,
                                                         ACMEKey                                             Key,
                                                         Func<HTTPRequest, ACMERequest, Task<HTTPResponse>>  Handler)
        {
            try
            {
                return await Handler(Request, VerifyACME(Request, Key));
            }
            catch (ACMEProblem problem)
            {
                return ACMEProblemResponse(Request, problem);
            }
            catch (Exception e)
            {
                Log.Error($"ACME: {Request.Path} failed: {e.Message}", "pki", "acme");
                return ACMEProblemResponse(Request, new ACMEProblem(500, "serverInternal", "Something went wrong inside the server."));
            }
        }

        private HTTPResponse ACMEHandle(HTTPRequest                                   Request,
                                        ACMEKey                                       Key,
                                        Func<HTTPRequest, ACMERequest, HTTPResponse>  Handler)
        {
            try
            {
                return Handler(Request, VerifyACME(Request, Key));
            }
            catch (ACMEProblem problem)
            {
                return ACMEProblemResponse(Request, problem);
            }
            catch (Exception e)
            {
                Log.Error($"ACME: {Request.Path} failed: {e.Message}", "pki", "acme");
                return ACMEProblemResponse(Request, new ACMEProblem(500, "serverInternal", "Something went wrong inside the server."));
            }
        }

        #endregion

        #region (private) VerifyACME(Request, Key)

        /// <summary>
        /// Check a request as RFC 8555, section 6.2 asks: a flattened JWS, an
        /// algorithm of public keys, a nonce handed out and not used before,
        /// the URL it was sent to, a "jwk" or a "kid" where each belongs, and a
        /// signature by that key - the account's, which must be valid.
        /// </summary>
        private ACMERequest VerifyACME(HTTPRequest  Request,
                                       ACMEKey      Key)
        {

            if (!Settings.Enabled)
                throw NoACME();

            if (Request.ContentType?.MediaType != "application/jose+json")
                throw new ACMEProblem(415, "malformed", "A request of ACME is sent as application/jose+json.");

            var jws   = ACMEJWS.Parse(Request.HTTPBodyAsUTF8String ?? "");

            if (!State.TryUseNonce(jws.Nonce))
                throw new ACMEProblem(400, "badNonce", "The nonce was never handed out here, is used up or is too old: a new one is in Replay-Nonce.");

            var base_ = ACMEBase(Request);
            var url   = ACMERoot(Request) + Request.Path.ToString();

            if (jws.URL != url)
                throw new ACMEProblem(401, "unauthorized", $"The JWS is for '{jws.URL}', and was sent to '{url}'.");

            if (jws.JWK is JObject jwk)
            {

                if (Key == ACMEKey.Account)
                    throw new ACMEProblem(400, "malformed", "This request is signed by the key of an account, named by its \"kid\".");

                ACMEJWS.Check(jwk);

                if (!jws.SignedBy(jwk))
                    throw new ACMEProblem(400, "malformed", "The signature of the JWS does not hold.");

                return new ACMERequest(jws, null, base_);

            }

            if (Key == ACMEKey.JWK)
                throw new ACMEProblem(400, "malformed", "A new account is asked for with its key as the \"jwk\", not with a \"kid\".");

            var prefix  = $"{base_}/acct/";
            var account = jws.KeyId!.StartsWith(prefix, StringComparison.Ordinal)
                              ? State.Account(jws.KeyId[prefix.Length..])
                              : null;

            if (account is null)
                throw new ACMEProblem(400, "accountDoesNotExist", $"'{jws.KeyId}' is no account here.");

            if (account.Status != "valid")
                throw new ACMEProblem(401, "unauthorized", $"The account '{account.Id}' is {account.Status}.");

            if (!jws.SignedBy(account.JWK))
                throw new ACMEProblem(400, "malformed", "The signature of the JWS does not hold by the key of the account.");

            return new ACMERequest(jws, account, base_);

        }

        #endregion

        #region (private) JSON of the resources

        private static String AccountURL(ACMEAccount  Account,
                                         String       Base)

            => $"{Base}/acct/{Account.Id}";

        private static JObject AccountJSON(ACMEAccount  Account,
                                           String       Base)
        {

            var json = new JObject(
                           new JProperty("status",     Account.Status),
                           new JProperty("contact",    new JArray(Account.Contacts)),
                           new JProperty("orders",     $"{Base}/acct/{Account.Id}/orders"),
                           new JProperty("createdAt",  Account.CreatedAt.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ"))
                       );

            if (Account.AgreedToTerms)
                json.Add(new JProperty("termsOfServiceAgreed", true));

            if (Account.ExternalAccountBinding is JObject binding)
                json.Add(new JProperty("externalAccountBinding", binding.DeepClone()));

            return json;

        }

        private JObject OrderJSON(ACMEOrder  Order,
                                  String     Base)
        {

            lock (State.Gate)
            {

                var status = Order.StatusAt(State.Now);

                var json   = new JObject(
                                 new JProperty("status",          status),
                                 new JProperty("expires",         Order.Expires.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ")),
                                 new JProperty("identifiers",     new JArray(Order.Identifiers.Select(identifier => identifier.ToJSON()))),
                                 new JProperty("authorizations",  new JArray(Order.Authorizations.Select(authorization => $"{Base}/authz/{authorization.Id}"))),
                                 new JProperty("finalize",        $"{Base}/finalize/{Order.Id}")
                             );

                if (Order.ProfileName is not null)
                    json.Add(new JProperty("profile", Order.ProfileName));

                // RFC 9773, section 5: reflected as it was sent.
                if (Order.ReplacesIdentifier is not null)
                    json.Add(new JProperty("replaces", Order.ReplacesIdentifier));

                if (Order.CertificateId is not null)
                    json.Add(new JProperty("certificate", $"{Base}/cert/{Order.CertificateId}"));

                if (status == "invalid")
                    json.Add(new JProperty("error", (Order.Error ?? Order.Authorizations.SelectMany(authorization => authorization.Challenges).
                                                                                          Select   (challenge     => challenge.Error).
                                                                                          OfType<ACMEProblem>().
                                                                                          FirstOrDefault()
                                                           ?? new ACMEProblem(403, "unauthorized", State.Now > Order.Expires
                                                                                                       ? "The order expired."
                                                                                                       : "Not every name of the order could be proven.")).ToJSON()));

                return json;

            }

        }

        private JObject AuthorizationJSON(ACMEAuthorization  Authorization,
                                          String             Base)
        {

            lock (State.Gate)
            {

                var json = new JObject(
                               new JProperty("status",      Authorization.StatusAt(State.Now)),
                               new JProperty("expires",     Authorization.Expires.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ")),
                               new JProperty("identifier",  new ACMEIdentifier(Authorization.Identifier.Type, Authorization.Identifier.Proven).ToJSON()),
                               new JProperty("challenges",  new JArray(Authorization.Challenges.Select(challenge => ChallengeJSON(challenge, Base))))
                           );

                if (Authorization.Identifier.IsWildcard)
                    json.Add(new JProperty("wildcard", true));

                return json;

            }

        }

        private static JObject ChallengeJSON(ACMEChallenge  Challenge,
                                             String         Base)
        {

            var json = new JObject(
                           new JProperty("type",    Challenge.Type),
                           new JProperty("url",     $"{Base}/chall/{Challenge.Id}"),
                           new JProperty("status",  Challenge.Status),
                           new JProperty("token",   Challenge.Token)
                       );

            if (Challenge.Validated is DateTimeOffset validated)
                json.Add(new JProperty("validated", validated.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ")));

            if (Challenge.Error is ACMEProblem error)
                json.Add(new JProperty("error", error.ToJSON()));

            return json;

        }

        #endregion

        #region (private) Answers

        /// <summary>
        /// Where the ACME server is as the client sees it: the scheme and the
        /// host it asked - or a trusted proxy in front says it asked - and
        /// "/acme".
        /// </summary>
        private String ACMEBase(HTTPRequest Request)
            => ACMERoot(Request) + Path;

        private String ACMERoot(HTTPRequest Request)
            => root(Request).TrimEnd('/');

        private static ACMEProblem NoACME()
            => new (404, "malformed", "ACME signs nothing here: the server was told no CA to sign with.");

        /// <summary>
        /// What every answer of ACME has: a fresh nonce, where the directory
        /// is, and that it is not to be cached.
        /// </summary>
        private HTTPResponse.Builder WithACMEHeaders(HTTPResponse.Builder  Builder,
                                                     HTTPRequest           Request,
                                                     String?               MoreLinks = null)
        {

            Builder.CacheControl = "no-store";
            Builder.Set("Replay-Nonce", State.NewNonce());
            Builder.Set("Link",         $"<{ACMEBase(Request)}/directory>;rel=\"index\"" + (MoreLinks is null ? "" : $", {MoreLinks}"));

            return Builder.WithCommonSecurityHeaders();

        }

        private HTTPResponse ACMEJSONResponse(HTTPRequest     Request,
                                              HTTPStatusCode  StatusCode,
                                              JObject         JSON,
                                              String?         Location   = null,
                                              String?         MoreLinks  = null)
        {

            var builder = new HTTPResponse.Builder(Request) {
                              HTTPStatusCode  = StatusCode,
                              ContentType     = HTTPContentType.Application.JSON_UTF8,
                              Content         = Encoding.UTF8.GetBytes(JSON.ToString(Formatting.None))
                          };

            if (Location is not null)
                builder.Set("Location", Location);

            return WithACMEHeaders(builder, Request, MoreLinks).AsImmutable;

        }

        private HTTPResponse ACMEProblemResponse(HTTPRequest  Request,
                                                 ACMEProblem  Problem,
                                                 String?      Allow   = null)
        {

            var builder = new HTTPResponse.Builder(Request) {
                              HTTPStatusCode  = HTTPStatusCode.TryParseUInt16((UInt16) Problem.Status, out var statusCode) ? statusCode : HTTPStatusCode.BadRequest,
                              ContentType     = ProblemContentType,
                              Content         = Encoding.UTF8.GetBytes(Problem.ToJSON().ToString(Formatting.None))
                          };

            if (Problem.Location is not null)
                builder.Set("Location", Problem.Location);

            // RFC 8555, section 6.6, and RFC 9110, section 10.2.3: seconds,
            // one at least - a Retry-After of 0 would be asked again at once.
            if (Problem.RetryAfter is TimeSpan retryAfter)
                builder.Set("Retry-After", Math.Max(1, (Int64) Math.Ceiling(retryAfter.TotalSeconds)).ToString(System.Globalization.CultureInfo.InvariantCulture));

            if (Allow is not null)
                builder.Set("Allow", Allow);

            return WithACMEHeaders(builder, Request).AsImmutable;

        }

        #endregion


        #region (private) Helpers

        private static HTTPContentType ContentType(String MediaType)

            => HTTPContentType.TryParse(MediaType, out var contentType)
                   ? contentType
                   : HTTPContentType.Application.OCTETSTREAM;

        /// <summary>
        /// A fingerprint as the issuer spells it: its hex digits, lower case.
        /// </summary>
        private static String Normalized(String Id)

            => new String(Id.Where(Uri.IsHexDigit).ToArray()).ToLowerInvariant();

        /// <summary>
        /// A reason of RFC 5280, section 5.3.1, by its name there.
        /// </summary>
        private static String ReasonInWords(Int32 Reason)

            => Reason switch {
                   1  => "keyCompromise",
                   2  => "caCompromise",
                   3  => "affiliationChanged",
                   4  => "superseded",
                   5  => "cessationOfOperation",
                   9  => "privilegeWithdrawn",
                   _  => "unspecified"
               };

        #endregion

        #region (private) ServerLog

        private sealed class ServerLog(ACMEServerLogger? Logger)
        {

            public void Info   (String Message, params String[] Tags) => Write(ACMEServerLogLevel.Info,    Message, Tags);
            public void Notice (String Message, params String[] Tags) => Write(ACMEServerLogLevel.Notice,  Message, Tags);
            public void Warning(String Message, params String[] Tags) => Write(ACMEServerLogLevel.Warning, Message, Tags);
            public void Error  (String Message, params String[] Tags) => Write(ACMEServerLogLevel.Error,   Message, Tags);

            private void Write(ACMEServerLogLevel Level, String Message, String[] Tags)
                => Logger?.Invoke(Level, Message, [ .. Tags.Where(tag => tag != "pki") ]);

        }

        #endregion

    }

}
