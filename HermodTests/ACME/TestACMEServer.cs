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
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.ACME
{

    using IPAddress = System.Net.IPAddress;

    /// <summary>
    /// A small ACME certificate authority for the tests, on a Hermod HTTP
    /// server on 127.0.0.1: enough of RFC 8555 to issue certificates, and
    /// strict where a client could get it wrong.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Strict:</b> every request is a JWS whose signature - ES256, ES384,
    /// ES512 or RS256, as far as <see cref="AccountAlgorithms"/> lets - is
    /// checked against the account's key, whose nonce must be one handed out and not
    /// used before, and whose "url" must be the URL it was sent to. A "jwk"
    /// is taken for a new account and for a revocation by the certificate's
    /// own key (ES256, ES384, ES512 or RS256 there), a "kid" for everything
    /// else. A
    /// certificate signing request must be signed by its key and name exactly
    /// the identifiers of the order.
    /// </para>
    /// <para>
    /// <b>Challenges are really looked at:</b> http-01 by a GET to
    /// <see cref="HTTP01Port"/> on 127.0.0.1 with the identifier as Host, as a
    /// certificate authority would on port 80; dns-01 in <see cref="TXTRecords"/>,
    /// the zone the tests' dns-01 delegates write to; tls-alpn-01, where
    /// <see cref="TLSALPN01EndPoint"/> is set, by a TLS handshake that offers
    /// "acme-tls/1" alone and names the identifier - or the reverse name of
    /// an address - as SNI (RFC 8737, RFC 8738). All asynchronously, as a
    /// real one does, so that the client has to wait for the verdict.
    /// </para>
    /// <para>
    /// The certificates come from an intermediate under a root of its own,
    /// with an authority key identifier, and with renewal information
    /// (RFC 9773) where <see cref="OfferRenewalInfo"/> says.
    /// </para>
    /// </remarks>
    public sealed class TestACMEServer : IAsyncDisposable
    {

        #region Data

        /// <summary>
        /// How long a validation may take. Everything is on this machine, so it is long only for
        /// what never answers - and generous, as a busy machine took more than ten seconds.
        /// </summary>
        private static readonly TimeSpan                               ValidationTimeout = TimeSpan.FromSeconds(60);

        /// <summary>
        /// How long a client of this server waits for it: longer than a validation may take, so
        /// that what failed is said by the server.
        /// </summary>
        public  static readonly TimeSpan                               PollTimeout       = TimeSpan.FromSeconds(90);

        private readonly HTTPServer                                    httpServer;
        private readonly HttpClient                                    validationClient  = new (new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = ValidationTimeout };
        private readonly ConcurrentDictionary<String, Byte>            nonces            = new ();
        private readonly ConcurrentDictionary<String, Account>         accounts          = new ();
        private readonly ConcurrentDictionary<String, Order>           orders            = new ();
        private readonly ConcurrentDictionary<String, Authorization>   authorizations    = new ();
        private readonly ConcurrentDictionary<String, Challenge>       challenges        = new ();
        private readonly ConcurrentDictionary<String, Issued>          certificates      = new ();
        private          Int32                                         counter;

        private readonly ECDsa             rootKey;
        private readonly ECDsa             intermediateKey;
        private readonly ConcurrentDictionary<Int32, X509Certificate2>  crossSigned  = new ();

        #endregion

        #region Properties

        /// <summary>Where the directory is.</summary>
        public Uri                                        DirectoryURL           { get; }

        /// <summary>The root of the certificates issued.</summary>
        public X509Certificate2                           Root                   { get; }

        /// <summary>The intermediate that signs them.</summary>
        public X509Certificate2                           Intermediate           { get; }

        /// <summary>Where http-01 answers are asked for: the port of the tests' "port 80".</summary>
        public UInt16                                     HTTP01Port             { get; set; }

        /// <summary>Where tls-alpn-01 answers are asked for, as on port 443, when the time comes; tls-alpn-01 is offered only where this is set.</summary>
        public Func<IPEndPoint?>?                         TLSALPN01EndPoint      { get; set; }

        /// <summary>The server names tls-alpn-01 handshakes asked for.</summary>
        public ConcurrentQueue<String>                    TLSALPN01ServerNames   { get; } = new ();

        /// <summary>The zone dns-01 answers are looked for in: name to values.</summary>
        public ConcurrentDictionary<String, ConcurrentDictionary<String, Byte>>  TXTRecords  { get; } = new (StringComparer.OrdinalIgnoreCase);

        /// <summary>How long issued certificates hold.</summary>
        public TimeSpan                                   CertificateLifetime    { get; set; } = TimeSpan.FromDays(90);

        /// <summary>Whether the directory names renewal information (RFC 9773).</summary>
        public Boolean                                    OfferRenewalInfo       { get; set; } = true;

        /// <summary>The thumbprints of the certificates whose window has been moved into the past - as before a revocation.</summary>
        public ConcurrentDictionary<String, Byte>          DueAtOnce              { get; } = new ();

        /// <summary>The MAC key of the external account binding asked for, by key identifier; none asked for when null.</summary>
        public (String KeyId, Byte[] Key)?                ExternalAccountBinding { get; set; }

        /// <summary>How many of the next nonces, good as they are, are refused as bad.</summary>
        public Int32                                      RefuseNextNonces;

        /// <summary>How many nonces were refused as bad.</summary>
        public Int32                                      NoncesRefused;

        /// <summary>How many orders were placed.</summary>
        public Int32                                      Orders;

        /// <summary>The "replaces" of every order that had one.</summary>
        public ConcurrentQueue<String>                    Replaces               { get; } = new ();

        /// <summary>What was validated how: "http-01 example.org", "dns-01 *.example.org".</summary>
        public ConcurrentQueue<String>                    Validations            { get; } = new ();

        /// <summary>The ARI identifiers of the certificates issued, as the authority sees them.</summary>
        public ConcurrentDictionary<String, String>       CertificateIdentifiers { get; } = new ();

        /// <summary>The Retry-After of every answer of renewal information, if any.</summary>
        public String?                                    RenewalRetryAfter      { get; set; }

        /// <summary>The explanationURL of every answer of renewal information, if any.</summary>
        public String?                                    RenewalExplanationURL  { get; set; }

        /// <summary>Whether every suggested window ends when it starts - which RFC 9773, section 4.2 calls no window.</summary>
        public Boolean                                    RenewalWindowOfNoLength { get; set; }

        /// <summary>The ARI identifiers whose renewal information was asked for, in order.</summary>
        public ConcurrentQueue<String>                    RenewalInfoAsked       { get; } = new ();

        /// <summary>How many orders one page of an account's list of orders has; a "next" link leads to the rest (RFC 8555, section 7.1.2.1).</summary>
        public Int32                                      OrdersPerPage          { get; set; } = 100;

        /// <summary>Whether the directory names "keyChange" (RFC 8555, section 7.3.5).</summary>
        public Boolean                                    OfferKeyChange         { get; set; } = true;

        /// <summary>Whether a key change is answered without a body, which section 7.3.5 allows.</summary>
        public Boolean                                    KeyChangeWithoutBody   { get; set; }

        /// <summary>The pages of lists of orders asked for, as "account.page".</summary>
        public ConcurrentQueue<String>                    OrderPagesAsked        { get; } = new ();

        /// <summary>For the request after every badNonce: the nonce of the badNonce answer, and the one the request carried.</summary>
        public ConcurrentQueue<(String Answered, String Carried)>  NoncesAfterBadNonce  { get; } = new ();

        /// <summary>What went wrong where a certificate was not issued.</summary>
        public ConcurrentQueue<String>                    IssuanceErrors         { get; } = new ();

        /// <summary>The JWS algorithms of account keys taken; another is refused with badSignatureAlgorithm, which names these (RFC 8555, section 6.2).</summary>
        public String[]                                   AccountAlgorithms      { get; set; } = [ "ES256", "ES384", "ES512", "RS256" ];

        /// <summary>The algorithm of every newAccount request that got through to the account.</summary>
        public ConcurrentQueue<String>                    NewAccountAlgorithms   { get; } = new ();

        /// <summary>Changed terms of service, where they are: every new order is refused with userActionRequired, linking to them (RFC 8555, section 7.3.3).</summary>
        public String?                                    ChangedTermsOfService  { get; set; }

        /// <summary>Where to agree to the changed terms: the "instance" of the userActionRequired.</summary>
        public String?                                    AgreeAt                { get; set; }

        /// <summary>How many new orders are refused next, as by a busy server (RFC 8555, section 6.6).</summary>
        public Int32                                      BusyAnswers;

        /// <summary>How many were refused so.</summary>
        public Int32                                      BusyRefused;

        /// <summary>The status of a busy refusal: 503 (serverInternal) or 429 (rateLimited).</summary>
        public Int32                                      BusyStatus             { get; set; } = 503;

        /// <summary>Its Retry-After, as sent; none where null.</summary>
        public String?                                    BusyRetryAfter         { get; set; } = "1";

        /// <summary>The revoked certificates, by serial number: the reason given, and what signed the request - "account", or the JWS algorithm of the certificate's key.</summary>
        public ConcurrentDictionary<String, (Int32? Reason, String SignedBy)>  Revoked  { get; } = new ();

        /// <summary>How many alternate chains every certificate has (RFC 8555, section 7.4.2): the n-th up to a root "Hermod Test ACME Alternate Root n" of its own.</summary>
        public Int32                                      AlternateChains        { get; set; }

        /// <summary>Whether an alternate chain is refused when it is fetched.</summary>
        public Boolean                                    RefuseAlternateChains  { get; set; }

        /// <summary>Whether an alternate chain is of another certificate than the one it is an alternate of.</summary>
        public Boolean                                    AlternateOfAnotherCertificate { get; set; }

        /// <summary>The alternate chains fetched, as "certificate-n".</summary>
        public ConcurrentQueue<String>                    AlternatesAsked        { get; } = new ();

        private volatile String?                          badNonceAnswer;

        #endregion

        #region Constructor(s)

        private TestACMEServer(HTTPServer HTTPServer)
        {

            this.httpServer    = HTTPServer;
            this.DirectoryURL  = new Uri($"{BaseURL}/directory");

            rootKey            = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            intermediateKey    = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            var rootRequest    = new CertificateRequest("CN=Hermod Test ACME Root", rootKey, HashAlgorithmName.SHA256);
            rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
            Root               = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));

            var intermediateRequest = new CertificateRequest("CN=Hermod Test ACME Intermediate", intermediateKey, HashAlgorithmName.SHA256);
            intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
            intermediateRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(intermediateRequest.PublicKey, false));
            intermediateRequest.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Root, true, false));
            Intermediate       = intermediateRequest.Create(Root, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5), [ 0x01, 0x02 ]).CopyWithPrivateKey(intermediateKey);

            Routes();

        }

        #endregion

        #region (static) StartAsync()

        /// <summary>
        /// A new certificate authority, listening.
        /// </summary>
        public static Task<TestACMEServer> StartAsync()

            => Task.FromResult(
                   new TestACMEServer(
                       new HTTPServer(
                           IPAddress:  IPv4Address.Localhost,
                           TCPPort:    IPPort.Zero,
                           AutoStart:  true
                       )
                   )
               );

        #endregion


        private String BaseURL
            => $"http://127.0.0.1:{httpServer.TCPPort}";

        private String Next()
            => Interlocked.Increment(ref counter).ToString();


        #region (private) Routes()

        private void Routes()
        {

            httpServer.AddMethodCallback(HTTPHostname.Any, HTTPMethod.GET,  HTTPPath.Parse("/directory"),
                                         HTTPDelegate: request => Task.FromResult(Json(request, HTTPStatusCode.OK, Directory())));

            httpServer.AddMethodCallback(HTTPHostname.Any, HTTPMethod.HEAD, HTTPPath.Parse("/new-nonce"),
                                         HTTPDelegate: request => Task.FromResult(Plain(request, HTTPStatusCode.OK)));

            httpServer.AddMethodCallback(HTTPHostname.Any, HTTPMethod.GET,  HTTPPath.Parse("/new-nonce"),
                                         HTTPDelegate: request => Task.FromResult(Plain(request, HTTPStatusCode.NoContent)));

            httpServer.AddMethodCallback(HTTPHostname.Any, HTTPMethod.GET,  HTTPPath.Parse("/renewal-info/{id}"),
                                         HTTPDelegate: request => Task.FromResult(RenewalInfo(request, request.ParsedURLParametersX["id"])));

            Post("/new-account",     (request, jws)     => NewAccount(request, jws), AllowJWK: true);
            Post("/key-change",      (request, jws)     => KeyChange (request, jws));
            Post("/acct/{id}",       (request, jws, id) => UpdateAccount(request, jws, id));
            Post("/orders/{id}",     (request, jws, id) => OrdersOf(request, jws, id));
            Post("/new-order",       (request, jws)     => NewOrder  (request, jws));
            Post("/order/{id}",      (request, jws, id) => Json(request, HTTPStatusCode.OK, OrderJSON(Owned(orders, id, jws))));
            Post("/authz/{id}",      (request, jws, id) => AuthorizationOf(request, jws, id));
            Post("/chall/{id}",      (request, jws, id) => RespondToChallenge(request, jws, id));
            Post("/finalize/{id}",   (request, jws, id) => Finalize(request, jws, id));
            Post("/cert/{id}",       (request, jws, id) => Certificate(request, jws, id));
            Post("/revoke-cert",     (request, jws)     => Revoke(request, jws), OrJWK: true);

        }

        private void Post(String Path, Func<HTTPRequest, VerifiedJWS, HTTPResponse> Handler, Boolean AllowJWK = false, Boolean OrJWK = false)

            => httpServer.AddMethodCallback(HTTPHostname.Any, HTTPMethod.POST, HTTPPath.Parse(Path),
                                            HTTPDelegate: request => Task.FromResult(Handle(request, AllowJWK, OrJWK, Handler)));

        private void Post(String Path, Func<HTTPRequest, VerifiedJWS, String, HTTPResponse> Handler)

            => Post(Path, (request, jws) => Handler(request, jws, request.ParsedURLParametersX["id"]));

        #endregion

        #region (private) Handle(Request, AllowJWK, Handler)

        private HTTPResponse Handle(HTTPRequest                                   Request,
                                    Boolean                                       AllowJWK,
                                    Boolean                                       OrJWK,
                                    Func<HTTPRequest, VerifiedJWS, HTTPResponse>  Handler)
        {
            try
            {
                return Handler(Request, Verify(Request, AllowJWK, OrJWK));
            }
            catch (ProblemException problem)
            {
                return Problem(Request, problem.Status, problem.Type, problem.Message, Extra: problem.Extra, Link: problem.Link, RetryAfter: problem.RetryAfter);
            }
        }

        #endregion

        #region (private) Verify(Request, AllowJWK, OrJWK)

        /// <summary>
        /// Check a request as RFC 8555, section 6.2 asks: a flattened JWS, ES256,
        /// a fresh nonce, the URL it was sent to, a "jwk" only where it may be,
        /// and a signature by the key of the account - or, where OrJWK says, by
        /// a key of its own: a certificate's, for its revocation.
        /// </summary>
        private VerifiedJWS Verify(HTTPRequest  Request,
                                   Boolean      AllowJWK,
                                   Boolean      OrJWK = false)
        {

            if (Request.ContentType?.ToString().StartsWith("application/jose+json", StringComparison.Ordinal) != true)
                throw new ProblemException(415, "malformed", $"Content-Type is '{Request.ContentType}', not application/jose+json.");

            var jws        = JsonConvert.DeserializeObject<JObject>(Request.HTTPBodyAsUTF8String ?? "")
                                 ?? throw new ProblemException(400, "malformed", "No JWS.");

            var protected_ = jws["protected"]?.Value<String>() ?? throw new ProblemException(400, "malformed", "No protected header.");
            var payload    = jws["payload"]  ?.Value<String>() ?? throw new ProblemException(400, "malformed", "No payload.");
            var signature  = Base64Url.DecodeFromChars(jws["signature"]?.Value<String>() ?? "");
            var header     = JObject.Parse(Encoding.UTF8.GetString(Base64Url.DecodeFromChars(protected_)));

            var algorithm  = header["alg"]?.Value<String>() ?? "";

            // A certificate's key, for its revocation, signs as it can; an account's
            // key signs with what the server takes.
            if (!(OrJWK && header["jwk"] is not null) && !AccountAlgorithms.Contains(algorithm))
                throw new ProblemException(400, "badSignatureAlgorithm", $"{algorithm} is not taken here.") {
                          Extra = new JObject(new JProperty("algorithms", new JArray(AccountAlgorithms)))
                      };

            var nonce      = header["nonce"]?.Value<String>() ?? "";

            if (Interlocked.Exchange(ref badNonceAnswer, null) is String answered)
                NoncesAfterBadNonce.Enqueue((answered, nonce));

            if (!nonces.TryRemove(nonce, out _))
                throw new ProblemException(400, "badNonce", $"Nonce '{nonce}' was never handed out, or used already.");

            if (Interlocked.Decrement(ref RefuseNextNonces) >= 0)
            {
                Interlocked.Increment(ref NoncesRefused);
                throw new ProblemException(400, "badNonce", "Nonce refused for the test.");
            }

            var url        = $"{BaseURL}{Request.Path}";

            if (header["url"]?.Value<String>() != url)
                throw new ProblemException(401, "unauthorized", $"The JWS is for '{header["url"]}', not for '{url}'.");

            Account? account = null;
            JObject  jwk;

            if (header["jwk"] is JObject givenJWK)
            {
                if (!AllowJWK && !OrJWK)
                    throw new ProblemException(400, "malformed", "A jwk where a kid belongs.");
                if (header["kid"] is not null)
                    throw new ProblemException(400, "malformed", "Both jwk and kid.");
                jwk = givenJWK;
            }
            else
            {
                if (AllowJWK)
                    throw new ProblemException(400, "malformed", "A kid where a jwk belongs.");
                account = accounts.Values.FirstOrDefault(candidate => candidate.URL == header["kid"]?.Value<String>())
                              ?? throw new ProblemException(400, "accountDoesNotExist", $"No account '{header["kid"]}'.");
                jwk     = account.JWK;

                // RFC 8555, section 7.3.6: no request of a deactivated account is taken.
                if (account.Status == "deactivated")
                    throw new ProblemException(401, "unauthorized", "The account is deactivated.");
            }

            var signed = Encoding.ASCII.GetBytes($"{protected_}.{payload}");

            if (!SignatureChecks(jwk, algorithm, signed, signature))
                throw new ProblemException(400, "malformed", "The signature does not check.");

            return new VerifiedJWS(
                       jwk,
                       account,
                       payload.Length == 0 ? null : JObject.Parse(Encoding.UTF8.GetString(Base64Url.DecodeFromChars(payload))),
                       algorithm
                   );

        }

        /// <summary>
        /// A signature by a key of any kind a certificate may have (RFC 7518,
        /// section 3.1), the algorithm matching the key.
        /// </summary>
        private static Boolean SignatureChecks(JObject  JWK,
                                               String   Algorithm,
                                               Byte[]   Data,
                                               Byte[]   Signature)
        {

            switch (Algorithm, JWK["kty"]?.Value<String>(), JWK["crv"]?.Value<String>())
            {

                case ("ES256", "EC", "P-256"):
                case ("ES384", "EC", "P-384"):
                case ("ES512", "EC", "P-521"):
                {
                    using var ecdsa = ECDsa.Create();
                    ecdsa.ImportSubjectPublicKeyInfo(PublicKeyOf(JWK), out _);
                    return ecdsa.VerifyData(Data, Signature, Algorithm switch { "ES384" => HashAlgorithmName.SHA384, "ES512" => HashAlgorithmName.SHA512, _ => HashAlgorithmName.SHA256 }, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                }

                case ("RS256", "RSA", _):
                {
                    using var rsa = RSA.Create();
                    rsa.ImportSubjectPublicKeyInfo(PublicKeyOf(JWK), out _);
                    return rsa.VerifyData(Data, Signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                }

                default:
                    throw new ProblemException(400, "badSignatureAlgorithm", $"{Algorithm} with a {JWK["kty"]} key {JWK["crv"]} is not taken.");

            }

        }

        /// <summary>
        /// The SubjectPublicKeyInfo of a JWK: EC on P-256, P-384 or P-521, or RSA.
        /// </summary>
        private static Byte[] PublicKeyOf(JObject JWK)
        {

            Byte[] Member(String Name)
                => Base64Url.DecodeFromChars(JWK[Name]?.Value<String>() ?? throw new ProblemException(400, "badPublicKey", $"The jwk has no '{Name}'."));

            switch (JWK["kty"]?.Value<String>())
            {

                case "EC":
                {
                    using var ecdsa = ECDsa.Create(new ECParameters {
                                          Curve = JWK["crv"]?.Value<String>() switch {
                                                      "P-256" => ECCurve.NamedCurves.nistP256,
                                                      "P-384" => ECCurve.NamedCurves.nistP384,
                                                      "P-521" => ECCurve.NamedCurves.nistP521,
                                                      _       => throw new ProblemException(400, "badPublicKey", $"No curve '{JWK["crv"]}'.")
                                                  },
                                          Q     = new ECPoint { X = Member("x"), Y = Member("y") }
                                      });
                    return ecdsa.ExportSubjectPublicKeyInfo();
                }

                case "RSA":
                {
                    using var rsa = RSA.Create(new RSAParameters { Modulus = Member("n"), Exponent = Member("e") });
                    return rsa.ExportSubjectPublicKeyInfo();
                }

                default:
                    throw new ProblemException(400, "badPublicKey", $"No key type '{JWK["kty"]}'.");

            }

        }

        /// <summary>
        /// RFC 7638: the required members of the key type, in lexicographic order.
        /// </summary>
        private static String ThumbprintOf(JObject JWK)

            => Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(
                   (JWK["kty"]?.Value<String>() == "RSA"
                        ? new JObject(
                              new JProperty("e",   JWK["e"]),
                              new JProperty("kty", JWK["kty"]),
                              new JProperty("n",   JWK["n"])
                          )
                        : new JObject(
                              new JProperty("crv", JWK["crv"]),
                              new JProperty("kty", JWK["kty"]),
                              new JProperty("x",   JWK["x"]),
                              new JProperty("y",   JWK["y"])
                          )).ToString(Formatting.None))));

        #endregion


        #region (private) NewAccount(Request, JWS)

        private HTTPResponse NewAccount(HTTPRequest  Request,
                                        VerifiedJWS  JWS)
        {

            var thumbprint = ThumbprintOf(JWS.JWK);

            NewAccountAlgorithms.Enqueue(JWS.Algorithm);

            if (accounts.TryGetValue(thumbprint, out var existing))
                return existing.Status == "deactivated"
                           ? throw new ProblemException(401, "unauthorized", "The account of this key is deactivated.")
                           : Json(Request, HTTPStatusCode.OK, AccountJSON(existing), existing.URL);

            if (JWS.Payload?["onlyReturnExisting"]?.Value<Boolean>() == true)
                throw new ProblemException(400, "accountDoesNotExist", "No account for this key.");

            if (JWS.Payload?["termsOfServiceAgreed"]?.Value<Boolean>() != true)
                throw new ProblemException(400, "malformed", "The terms of service are to be agreed to.");

            if (ExternalAccountBinding is (String keyId, Byte[] macKey))
            {

                var binding    = JWS.Payload?["externalAccountBinding"] as JObject
                                     ?? throw new ProblemException(400, "externalAccountRequired", "An external account binding is required.");

                var protected_ = binding["protected"]!.Value<String>()!;
                var payload    = binding["payload"]!.Value<String>()!;
                var header     = JObject.Parse(Encoding.UTF8.GetString(Base64Url.DecodeFromChars(protected_)));

                if (header["alg"]?.Value<String>() != "HS256" ||
                    header["kid"]?.Value<String>() != keyId ||
                    header["url"]?.Value<String>() != $"{BaseURL}/new-account")
                    throw new ProblemException(400, "malformed", "The external account binding's header is not right.");

                if (!CryptographicOperations.FixedTimeEquals(HMACSHA256.HashData(macKey, Encoding.ASCII.GetBytes($"{protected_}.{payload}")),
                                                             Base64Url.DecodeFromChars(binding["signature"]!.Value<String>()!)))
                    throw new ProblemException(400, "unauthorized", "The external account binding's MAC does not check.");

                if (ThumbprintOf(JObject.Parse(Encoding.UTF8.GetString(Base64Url.DecodeFromChars(payload)))) != thumbprint)
                    throw new ProblemException(400, "malformed", "The external account binding binds another key.");

            }

            var id      = Next();
            var account = new Account(
                              id,
                              $"{BaseURL}/acct/{id}",
                              JWS.JWK,
                              (JWS.Payload?["contact"] as JArray)?.Select(contact => contact.Value<String>()!).ToArray() ?? []
                          );

            accounts[thumbprint] = account;

            return Json(Request, HTTPStatusCode.Created, AccountJSON(account), account.URL);

        }

        #endregion

        #region (private) UpdateAccount(Request, JWS, Id)

        /// <summary>
        /// RFC 8555, sections 7.3.2 and 7.3.6: new contacts, or the status
        /// "deactivated" - or nothing, to read the account.
        /// </summary>
        private HTTPResponse UpdateAccount(HTTPRequest  Request,
                                           VerifiedJWS  JWS,
                                           String       Id)
        {

            var account = JWS.Account!;

            if (account.Id != Id)
                throw new ProblemException(403, "unauthorized", "Not this account's.");

            lock (account)
            {

                if (JWS.Payload?["status"] is JToken status)
                {
                    if (status.Value<String>() != "deactivated")
                        throw new ProblemException(400, "malformed", "An account's status is changed only to \"deactivated\".");
                    account.Status = "deactivated";
                }

                if (JWS.Payload?["contact"] is JToken contact)
                    account.Contacts = (contact as JArray ?? throw new ProblemException(400, "malformed", "\"contact\" is an array.")).
                                           Select(url => url.Value<String>()!).
                                           ToArray();

                return Json(Request, HTTPStatusCode.OK, AccountJSON(account));

            }

        }

        #endregion

        #region (private) OrdersOf(Request, JWS, Id)

        /// <summary>
        /// RFC 8555, section 7.1.2.1: the account's orders, <see cref="OrdersPerPage"/>
        /// to a page, each page linking to the next one.
        /// </summary>
        private HTTPResponse OrdersOf(HTTPRequest  Request,
                                      VerifiedJWS  JWS,
                                      String       Id)
        {

            var dot     = Id.IndexOf('.');
            var account = JWS.Account!;

            if (dot < 0 || account.Id != Id[..dot] || !Int32.TryParse(Id[(dot + 1)..], out var page) || page < 0)
                throw new ProblemException(403, "unauthorized", "Not this account's.");

            if (JWS.Payload is not null)
                throw new ProblemException(400, "malformed", "A list of orders is asked for by POST-as-GET.");

            OrderPagesAsked.Enqueue(Id);

            var all      = orders.Values.Where(order => order.Owner == account).OrderBy(order => Int32.Parse(order.Id)).ToArray();
            var json     = new JObject(new JProperty("orders", new JArray(all.Skip(page * OrdersPerPage).Take(OrdersPerPage).Select(order => $"{BaseURL}/order/{order.Id}"))));
            return Json(Request, HTTPStatusCode.OK, json,
                        Link: (page + 1) * OrdersPerPage < all.Length
                                  ? $"<{BaseURL}/orders/{account.Id}.{page + 1}>;rel=\"next\""
                                  : null);

        }

        #endregion

        #region (private) KeyChange(Request, JWS)

        /// <summary>
        /// RFC 8555, section 7.3.5: the outer JWS signed by the account's key,
        /// the inner one by the new key - with the new key as its "jwk", the
        /// outer "url", no nonce - naming the account and its old key.
        /// </summary>
        private HTTPResponse KeyChange(HTTPRequest  Request,
                                       VerifiedJWS  JWS)
        {

            var account    = JWS.Account!;
            var inner      = JWS.Payload ?? throw new ProblemException(400, "malformed", "The payload of a key change is a JWS.");

            var protected_ = inner["protected"]?.Value<String>() ?? throw new ProblemException(400, "malformed", "The inner JWS has no protected header.");
            var payload    = inner["payload"]  ?.Value<String>() ?? throw new ProblemException(400, "malformed", "The inner JWS has no payload.");
            var signature  = Base64Url.DecodeFromChars(inner["signature"]?.Value<String>() ?? "");
            var header     = JObject.Parse(Encoding.UTF8.GetString(Base64Url.DecodeFromChars(protected_)));

            var innerAlgorithm = header["alg"]?.Value<String>() ?? "";

            if (!AccountAlgorithms.Contains(innerAlgorithm))
                throw new ProblemException(400, "badSignatureAlgorithm", $"{innerAlgorithm} is not taken here.") {
                          Extra = new JObject(new JProperty("algorithms", new JArray(AccountAlgorithms)))
                      };

            if (header["nonce"] is not null)
                throw new ProblemException(400, "malformed", "The inner JWS has a nonce.");

            if (header["url"]?.Value<String>() != $"{BaseURL}{Request.Path}")
                throw new ProblemException(400, "malformed", "The inner JWS is for another URL than the outer one.");

            var newJWK     = header["jwk"] as JObject ?? throw new ProblemException(400, "malformed", "The inner JWS has no jwk.");

            if (!SignatureChecks(newJWK, innerAlgorithm, Encoding.ASCII.GetBytes($"{protected_}.{payload}"), signature))
                throw new ProblemException(400, "malformed", "The inner JWS is not signed by the new key.");

            var change     = JObject.Parse(Encoding.UTF8.GetString(Base64Url.DecodeFromChars(payload)));

            if (change["account"]?.Value<String>() != account.URL)
                throw new ProblemException(400, "malformed", "The key change names another account.");

            if (change["oldKey"] is not JObject oldKey || ThumbprintOf(oldKey) != ThumbprintOf(account.JWK))
                throw new ProblemException(400, "malformed", "The key change names another old key.");

            var oldThumbprint = ThumbprintOf(account.JWK);
            var newThumbprint = ThumbprintOf(newJWK);

            if (accounts.TryGetValue(newThumbprint, out var other))
                return Problem(Request, 409, "conflict", "The new key is another account's.", Location: other.URL);

            lock (account)
            {
                account.JWK = newJWK;
                accounts[newThumbprint] = account;
                accounts.TryRemove(oldThumbprint, out _);
            }

            return KeyChangeWithoutBody
                       ? Plain(Request, HTTPStatusCode.OK)
                       : Json(Request, HTTPStatusCode.OK, AccountJSON(account));

        }

        #endregion

        #region (private) NewOrder(Request, JWS)

        private HTTPResponse NewOrder(HTTPRequest  Request,
                                      VerifiedJWS  JWS)
        {

            if (Interlocked.Decrement(ref BusyAnswers) >= 0)
            {
                Interlocked.Increment(ref BusyRefused);
                throw new ProblemException(BusyStatus, BusyStatus == 429 ? "rateLimited" : "serverInternal", "Busy; come again later.") {
                          RetryAfter = BusyRetryAfter
                      };
            }

            if (ChangedTermsOfService is String terms)
                throw new ProblemException(403, "userActionRequired", "The terms of service have changed.") {
                          Extra = AgreeAt is not null ? new JObject(new JProperty("instance", AgreeAt)) : null,
                          Link  = $"<{terms}>;rel=\"terms-of-service\""
                      };

            var identifiers = (JWS.Payload?["identifiers"] as JArray)?.OfType<JObject>().
                                  Select(identifier => (Type: identifier["type"]!.Value<String>()!, Value: identifier["value"]!.Value<String>()!)).
                                  ToArray() ?? [];

            if (identifiers.Length == 0)
                throw new ProblemException(400, "malformed", "No identifiers.");

            if (JWS.Payload?["replaces"]?.Value<String>() is String replaces)
            {
                if (!CertificateIdentifiers.Values.Contains(replaces))
                    throw new ProblemException(409, "conflict", $"'{replaces}' is no certificate of this authority.");
                Replaces.Enqueue(replaces);
            }

            Interlocked.Increment(ref Orders);

            var order = new Order(Next(), JWS.Account!, identifiers, JWS.Payload?["profile"]?.Value<String>());

            foreach (var (type, value) in identifiers)
            {

                var wildcard       = value.StartsWith("*.", StringComparison.Ordinal);
                var authorization  = new Authorization(Next(), JWS.Account!, (type, wildcard ? value[2..] : value), wildcard);
                var token          = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));

                // As Let's Encrypt: no http-01 for a wildcard, no dns-01 for an address.
                if (!wildcard)
                    authorization.Challenges.Add(challenges[$"{authorization.Id}h"] = new Challenge($"{authorization.Id}h", authorization, "http-01", token));

                if (type == "dns")
                    authorization.Challenges.Add(challenges[$"{authorization.Id}d"] = new Challenge($"{authorization.Id}d", authorization, "dns-01",  token));

                if (!wildcard && TLSALPN01EndPoint is not null)
                    authorization.Challenges.Add(challenges[$"{authorization.Id}t"] = new Challenge($"{authorization.Id}t", authorization, "tls-alpn-01", token));

                authorizations[authorization.Id] = authorization;
                order.Authorizations.Add(authorization);

            }

            orders[order.Id] = order;

            return Json(Request, HTTPStatusCode.Created, OrderJSON(order), $"{BaseURL}/order/{order.Id}");

        }

        #endregion

        #region (private) RespondToChallenge(Request, JWS, Id)

        private HTTPResponse RespondToChallenge(HTTPRequest  Request,
                                                VerifiedJWS  JWS,
                                                String       Id)
        {

            var challenge = Owned(challenges, Id, JWS);

            if (JWS.Payload is null)
                return Json(Request, HTTPStatusCode.OK, ChallengeJSON(challenge));

            lock (challenge.Authorization)
            {

                if (challenge.Status != "pending" || challenge.Authorization.Status != "pending")
                    return Json(Request, HTTPStatusCode.OK, ChallengeJSON(challenge));

                challenge.Status = "processing";

            }

            var keyAuthorization = $"{challenge.Token}.{ThumbprintOf(JWS.Account!.JWK)}";

            _ = Task.Run(async () => {

                // A moment later, as a real authority would: the client has to wait.
                await Task.Delay(150);

                String? error = null;

                try
                {

                    if (challenge.Type == "http-01")
                    {

                        using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{HTTP01Port}/.well-known/acme-challenge/{challenge.Token}");
                        request.Headers.Host = challenge.Authorization.Identifier.Value;

                        using var response = await validationClient.SendAsync(request);
                        var       body     = (await response.Content.ReadAsStringAsync()).Trim();

                        if (!response.IsSuccessStatusCode)
                            error = $"http-01: HTTP {(Int32) response.StatusCode} from {challenge.Authorization.Identifier.Value}";
                        else if (body != keyAuthorization)
                            error = $"http-01: '{body}' is not the key authorization";

                    }
                    else if (challenge.Type == "tls-alpn-01")
                        error = await TLSALPN01Error(challenge, keyAuthorization);

                    else
                    {

                        var expected = Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(keyAuthorization)));

                        if (!TXTRecords.TryGetValue($"_acme-challenge.{challenge.Authorization.Identifier.Value}", out var values) ||
                            !values.ContainsKey(expected))
                            error = $"dns-01: no TXT record '{expected}' at _acme-challenge.{challenge.Authorization.Identifier.Value}";

                    }

                }
                catch (Exception e)
                {
                    error = $"{challenge.Type}: {e.Message}";
                }

                lock (challenge.Authorization)
                {

                    challenge.Status               = error is null ? "valid" : "invalid";
                    challenge.Error                = error;
                    challenge.Authorization.Status = challenge.Status;

                    if (error is null)
                        Validations.Enqueue($"{challenge.Type} {(challenge.Authorization.Wildcard ? "*." : "")}{challenge.Authorization.Identifier.Value}");

                }

            });

            return Json(Request, HTTPStatusCode.OK, ChallengeJSON(challenge));

        }

        #endregion

        #region (private) TLSALPN01Error(Challenge, KeyAuthorization)

        /// <summary>
        /// What is wrong with the tls-alpn-01 answer (RFC 8737, section 3), or
        /// null: a handshake that offers "acme-tls/1" alone, with the name - or
        /// the reverse name of an address (RFC 8738, section 6) - as SNI, must
        /// negotiate it, and show a certificate with that name or address as its
        /// only alternative name, and the digest of the key authorization in a
        /// critical acmeIdentifier extension.
        /// </summary>
        private async Task<String?> TLSALPN01Error(Challenge  Challenge,
                                                   String     KeyAuthorization)
        {

            var identifier  = Challenge.Authorization.Identifier;

            if (TLSALPN01EndPoint?.Invoke() is not IPEndPoint endPoint)
                return "tls-alpn-01: nothing listens";

            var address     = identifier.Type == "ip" ? IPAddress.Parse(identifier.Value) : null;
            var serverName  = address is null
                                  ? identifier.Value
                                  : address.AddressFamily == AddressFamily.InterNetwork
                                        ? String.Join('.', address.GetAddressBytes().Reverse()) + ".in-addr.arpa"
                                        : String.Concat(address.GetAddressBytes().Reverse().Select(b => $"{b & 0xF:x}.{b >> 4:x}.")) + "ip6.arpa";

            TLSALPN01ServerNames.Enqueue(serverName);

            using var timeout  = new CancellationTokenSource(ValidationTimeout);
            using var tcp      = new TcpClient(endPoint.AddressFamily);

            await tcp.ConnectAsync(endPoint.Address.Equals(IPAddress.IPv6Any) ? IPAddress.IPv6Loopback :
                                   endPoint.Address.Equals(IPAddress.Any)     ? IPAddress.Loopback     :
                                                                                endPoint.Address,
                                   endPoint.Port,
                                   timeout.Token);

            X509Certificate2? shown = null;

            await using var tls = new SslStream(tcp.GetStream(), false, (sender, certificate, chain, errors) => {
                                      if (certificate is not null)
                                          shown = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                                      return true;
                                  });

            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                                                    TargetHost                      = serverName,
                                                    ApplicationProtocols            = [ new SslApplicationProtocol("acme-tls/1") ],
                                                    EnabledSslProtocols             = SslProtocols.Tls12 | SslProtocols.Tls13,
                                                    CertificateRevocationCheckMode  = X509RevocationMode.NoCheck
                                                },
                                                timeout.Token);

            using var shownCertificate = shown;

            if (tls.NegotiatedApplicationProtocol.ToString() != "acme-tls/1")
                return $"tls-alpn-01: '{tls.NegotiatedApplicationProtocol}' negotiated, not acme-tls/1";

            if (shownCertificate is null)
                return "tls-alpn-01: no certificate";

            var alternativeNames  = shownCertificate.Extensions["2.5.29.17"] is X509Extension extension
                                        ? new X509SubjectAlternativeNameExtension(extension.RawData)
                                        : null;
            var dnsNames          = alternativeNames?.EnumerateDnsNames().  ToArray() ?? [];
            var ipAddresses       = alternativeNames?.EnumerateIPAddresses().ToArray() ?? [];

            var namesIt           = address is null
                                        ? dnsNames.Length == 1 && ipAddresses.Length == 0 && String.Equals(dnsNames[0], identifier.Value, StringComparison.OrdinalIgnoreCase)
                                        : ipAddresses.Length == 1 && dnsNames.Length == 0 && ipAddresses[0].Equals(address);

            if (!namesIt)
                return $"tls-alpn-01: the certificate names '{String.Join(", ", dnsNames.Concat(ipAddresses.Select(ip => ip.ToString())))}', not {identifier.Value} alone";

            var acmeIdentifier    = shownCertificate.Extensions["1.3.6.1.5.5.7.1.31"];

            if (acmeIdentifier is null || !acmeIdentifier.Critical)
                return "tls-alpn-01: no critical acmeIdentifier extension";

            Byte[] digest = [ 0x04, 0x20, .. SHA256.HashData(Encoding.UTF8.GetBytes(KeyAuthorization)) ];

            if (!acmeIdentifier.RawData.SequenceEqual(digest))
                return "tls-alpn-01: the acmeIdentifier is not the digest of the key authorization";

            return null;

        }

        #endregion

        #region (private) Finalize(Request, JWS, Id)

        private HTTPResponse Finalize(HTTPRequest  Request,
                                      VerifiedJWS  JWS,
                                      String       Id)
        {

            var order = Owned(orders, Id, JWS);

            if (StatusOf(order) != "ready")
                throw new ProblemException(403, "orderNotReady", $"The order is {StatusOf(order)}.");

            var csr = CertificateRequest.LoadSigningRequest(
                          Base64Url.DecodeFromChars(JWS.Payload?["csr"]?.Value<String>() ?? ""),
                          HashAlgorithmName.SHA256,
                          CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions,
                          // An RSA key's request is signed with PKCS#1 v1.5, as ACMEClient makes it.
                          RSASignaturePadding.Pkcs1
                      );

            var named = csr.CertificateExtensions.OfType<X509SubjectAlternativeNameExtension>().
                            SelectMany(names => names.EnumerateDnsNames().  Select(name    => (Type: "dns", Value: name)).
                                       Concat(names.EnumerateIPAddresses().Select(address => (Type: "ip",  Value: address.ToString())))).
                            ToHashSet();

            if (!named.SetEquals(order.Identifiers))
                throw new ProblemException(400, "badCSR", $"The CSR names {String.Join(", ", named)}, the order {String.Join(", ", order.Identifiers)}.");

            order.Finalized = true;

            _ = Task.Run(async () => {

                await Task.Delay(150);

                try
                {

                    var request = new CertificateRequest(csr.SubjectName, csr.PublicKey, HashAlgorithmName.SHA256);

                    foreach (var extension in csr.CertificateExtensions)
                        request.CertificateExtensions.Add(extension);

                    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                    request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));
                    request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Intermediate, true, false));

                    // A serial number whose first octet has its high bit set: its DER
                    // encoding gets a leading zero, which belongs in the ARI identifier.
                    var serial    = RandomNumberGenerator.GetBytes(16);
                    serial[0]    |= 0x80;

                    var notBefore = DateTimeOffset.UtcNow.AddMinutes(-1);
                    // By the generator, not the issuer's certificate: that one refuses a key
                    // of another kind than its own - an RSA key under the ECDSA intermediate.
                    var leaf      = request.Create(Intermediate.SubjectName, X509SignatureGenerator.CreateForECDsa(intermediateKey), notBefore, notBefore + CertificateLifetime, serial);
                    var issued    = new Issued(Next(), JWS.Account!, leaf,
                                               leaf.ExportCertificatePem() + "\n" + Intermediate.ExportCertificatePem() + "\n");

                    // The authority's own reckoning of the ARI identifier: the key
                    // identifier of the intermediate, and the serial number as encoded.
                    var keyIdentifier = new X509SubjectKeyIdentifierExtension(
                                            new AsnEncodedData(Intermediate.Extensions.First(extension => extension.Oid?.Value == "2.5.29.14")), false
                                        ).SubjectKeyIdentifierBytes;

                    CertificateIdentifiers[issued.Id] = $"{Base64Url.EncodeToString(keyIdentifier.Span)}.{Base64Url.EncodeToString([ 0x00, .. serial ])}";
                    certificates[issued.Id]           = issued;
                    order.CertificateId               = issued.Id;

                }
                catch (Exception e)
                {
                    // Seen by the test, rather than an order that never comes.
                    IssuanceErrors.Enqueue(e.ToString());
                }

            });

            return Json(Request, HTTPStatusCode.OK, OrderJSON(order));

        }

        #endregion

        #region (private) AuthorizationOf(Request, JWS, Id)

        /// <summary>
        /// An authorization, read by POST-as-GET - or deactivated (RFC 8555,
        /// section 7.5.2), the one change a client may make to it, and only
        /// while it is pending or valid.
        /// </summary>
        private HTTPResponse AuthorizationOf(HTTPRequest  Request,
                                             VerifiedJWS  JWS,
                                             String       Id)
        {

            var authorization = Owned(authorizations, Id, JWS);

            if (JWS.Payload is JObject payload)
            {

                if (payload["status"]?.Value<String>() != "deactivated" || payload.Count != 1)
                    throw new ProblemException(400, "malformed", "An authorization is changed only to \"deactivated\" (RFC 8555, section 7.5.2).");

                lock (authorization)
                {

                    if (authorization.Status is not "pending" and not "valid")
                        throw new ProblemException(400, "malformed", $"The authorization is {authorization.Status}: only a pending or a valid one is deactivated.");

                    authorization.Status = "deactivated";

                }

            }

            return Json(Request, HTTPStatusCode.OK, AuthorizationJSON(authorization));

        }

        #endregion

        #region (private) Revoke(Request, JWS)

        /// <summary>
        /// RFC 8555, section 7.6: a certificate is revoked by the account that
        /// ordered it, or by whoever signs with its own key.
        /// </summary>
        private HTTPResponse Revoke(HTTPRequest  Request,
                                    VerifiedJWS  JWS)
        {

            var der    = Base64Url.DecodeFromChars(JWS.Payload?["certificate"]?.Value<String>() ?? throw new ProblemException(400, "malformed", "No \"certificate\"."));
            var reason = JWS.Payload!["reason"]?.Value<Int32?>();
            var issued = certificates.Values.FirstOrDefault(candidate => candidate.Certificate.RawData.AsSpan().SequenceEqual(der))
                             ?? throw new ProblemException(404, "malformed", "No certificate of this authority.");

            if (JWS.Account is not null)
            {
                if (issued.Owner != JWS.Account)
                    throw new ProblemException(403, "unauthorized", "The certificate is another account's.");
            }
            else if (!PublicKeyOf(JWS.JWK).AsSpan().SequenceEqual(issued.Certificate.PublicKey.ExportSubjectPublicKeyInfo()))
                throw new ProblemException(403, "unauthorized", "The \"jwk\" is not the certificate's key.");

            // RFC 5280, section 5.3.1: 0 to 10 but 7; a CA takes a few of them only.
            if (reason is not null and not (0 or 1 or 3 or 4 or 5))
                throw new ProblemException(400, "badRevocationReason", $"The reason {reason} is not taken.");

            if (!Revoked.TryAdd(issued.Certificate.SerialNumber, (reason, JWS.Account is not null ? "account" : JWS.Algorithm)))
                throw new ProblemException(400, "alreadyRevoked", "The certificate is revoked already.");

            return Plain(Request, HTTPStatusCode.OK);

        }

        #endregion

        #region (private) Certificate(Request, JWS, Id)

        /// <summary>
        /// A certificate's chain (RFC 8555, section 7.4.2) - its default one, or
        /// with "-n" its n-th alternate; each with "alternate" links to all
        /// others, in one Link field.
        /// </summary>
        private HTTPResponse Certificate(HTTPRequest  Request,
                                         VerifiedJWS  JWS,
                                         String       Id)
        {

            if (Request.Accept.ToString().Contains("application/pem-certificate-chain") != true)
                throw new ProblemException(406, "malformed", "Accept application/pem-certificate-chain.");

            var dash      = Id.IndexOf('-');
            var alternate = dash > 0 && Int32.TryParse(Id[(dash + 1)..], out var n) && n >= 1 && n <= AlternateChains ? n : 0;
            var issued    = Owned(certificates, dash > 0 ? Id[..dash] : Id, JWS);
            var pem       = issued.Pem;

            if (dash > 0)
            {

                if (alternate == 0)
                    throw new ProblemException(404, "malformed", $"No alternate '{Id}'.");

                AlternatesAsked.Enqueue(Id);

                if (RefuseAlternateChains)
                    throw new ProblemException(500, "serverInternal", "The alternate chain is not there today.");

                pem = (AlternateOfAnotherCertificate ? Intermediate : issued.Certificate).ExportCertificatePem() + "\n" +
                      CrossSigned(alternate).ExportCertificatePem() + "\n";

            }

            var links     = Enumerable.Range(0, AlternateChains + 1).
                                       Where (other => other != alternate).
                                       Select(other => $"<{BaseURL}/cert/{issued.Id}{(other > 0 ? $"-{other}" : "")}>;rel=\"alternate\"").
                                       ToArray();

            var builder   = new HTTPResponse.Builder(Request) {
                                HTTPStatusCode  = HTTPStatusCode.OK,
                                ContentType     = ContentType("application/pem-certificate-chain"),
                                Content         = Encoding.ASCII.GetBytes(pem)
                            }.Set("Replay-Nonce", NewNonce());

            if (AlternateChains > 0)
                builder.Set("Link", String.Join(", ", links));

            return builder.AsImmutable;

        }

        /// <summary>
        /// The intermediate, cross-signed by the n-th alternate root.
        /// </summary>
        private X509Certificate2 CrossSigned(Int32 N)

            => crossSigned.GetOrAdd(N, n => {

                   using var alternateRootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

                   var rootRequest   = new CertificateRequest($"CN=Hermod Test ACME Alternate Root {n}", alternateRootKey, HashAlgorithmName.SHA256);
                   rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                   rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
                   using var root    = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));

                   var crossRequest  = new CertificateRequest(Intermediate.SubjectName, intermediateKey, HashAlgorithmName.SHA256);
                   crossRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
                   crossRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(crossRequest.PublicKey, false));
                   crossRequest.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(root, true, false));

                   return crossRequest.Create(root, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5), [ 0x02, (Byte) n ]);

               });

        #endregion

        #region (private) RenewalInfo(Request, Id)

        private HTTPResponse RenewalInfo(HTTPRequest  Request,
                                         String       Id)
        {

            var issued = certificates.Values.FirstOrDefault(certificate => CertificateIdentifiers.TryGetValue(certificate.Id, out var id) && id == Id);

            RenewalInfoAsked.Enqueue(Id);

            if (issued is null)
                return Problem(Request, 404, "malformed", $"No certificate '{Id}'.");

            var (start, end) = DueAtOnce.ContainsKey(issued.Certificate.Thumbprint)
                                   ? (DateTimeOffset.UtcNow.AddHours(-2), DateTimeOffset.UtcNow.AddHours(-1))
                                   : (new DateTimeOffset(issued.Certificate.NotAfter.ToUniversalTime()) - CertificateLifetime / 3,
                                      new DateTimeOffset(issued.Certificate.NotAfter.ToUniversalTime()) - CertificateLifetime / 4);

            // Half the lifetime before the end: apart from the third a client takes
            // where there is no window, so that the two can be told apart.
            if (RenewalWindowOfNoLength)
                start = end = new DateTimeOffset(issued.Certificate.NotAfter.ToUniversalTime()) - CertificateLifetime / 2;

            var json = new JObject(
                           new JProperty("suggestedWindow", new JObject(
                               new JProperty("start", start.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ")),
                               new JProperty("end",   end.  UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ"))
                           ))
                       );

            if (RenewalExplanationURL is not null)
                json["explanationURL"] = RenewalExplanationURL;

            var builder = new HTTPResponse.Builder(Request) {
                              HTTPStatusCode  = HTTPStatusCode.OK,
                              ContentType     = HTTPContentType.Application.JSON_UTF8,
                              Content         = Encoding.UTF8.GetBytes(json.ToString(Formatting.None))
                          };

            if (RenewalRetryAfter is not null)
                builder.Set("Retry-After", RenewalRetryAfter);

            return builder.AsImmutable;

        }

        #endregion


        #region (private) JSON of the resources

        private JObject AccountJSON(Account Account)

            => new (
                   new JProperty("status",   Account.Status),
                   new JProperty("contact",  new JArray(Account.Contacts)),
                   new JProperty("orders",   $"{BaseURL}/orders/{Account.Id}.0")
               );

        private JObject Directory()
        {

            var directory = new JObject(
                                new JProperty("newNonce",    $"{BaseURL}/new-nonce"),
                                new JProperty("newAccount",  $"{BaseURL}/new-account"),
                                new JProperty("newOrder",    $"{BaseURL}/new-order"),
                                new JProperty("revokeCert",  $"{BaseURL}/revoke-cert"),
                                new JProperty("meta",        new JObject(
                                                                 new JProperty("termsOfService",           "https://example.org/terms"),
                                                                 new JProperty("externalAccountRequired",  ExternalAccountBinding is not null),
                                                                 new JProperty("profiles",                 new JObject(new JProperty("classic", "The usual one.")))
                                                             ))
                            );

            if (OfferRenewalInfo)
                directory["renewalInfo"] = $"{BaseURL}/renewal-info";

            if (OfferKeyChange)
                directory["keyChange"]   = $"{BaseURL}/key-change";

            return directory;

        }

        private String StatusOf(Order Order)

            => Order.CertificateId is not null                                       ? "valid"
             : Order.Authorizations.Any(authorization => authorization.Status is "invalid" or "deactivated") ? "invalid"
             : Order.Finalized                                                        ? "processing"
             : Order.Authorizations.All(authorization => authorization.Status == "valid")   ? "ready"
             :                                                                          "pending";

        private JObject OrderJSON(Order Order)
        {

            var json = new JObject(
                           new JProperty("status",          StatusOf(Order)),
                           new JProperty("expires",         DateTime.UtcNow.AddDays(7).ToString("yyyy-MM-ddTHH:mm:ssZ")),
                           new JProperty("identifiers",     new JArray(Order.Identifiers.Select(identifier => new JObject(new JProperty("type", identifier.Type), new JProperty("value", identifier.Value))))),
                           new JProperty("authorizations",  new JArray(Order.Authorizations.Select(authorization => $"{BaseURL}/authz/{authorization.Id}"))),
                           new JProperty("finalize",        $"{BaseURL}/finalize/{Order.Id}")
                       );

            if (Order.CertificateId is not null)
                json["certificate"] = $"{BaseURL}/cert/{Order.CertificateId}";

            if (Order.Profile is not null)
                json["profile"] = Order.Profile;

            return json;

        }

        private JObject AuthorizationJSON(Authorization Authorization)
        {

            lock (Authorization)
            {

                var json = new JObject(
                               new JProperty("status",      Authorization.Status),
                               new JProperty("identifier",  new JObject(new JProperty("type", Authorization.Identifier.Type), new JProperty("value", Authorization.Identifier.Value))),
                               new JProperty("challenges",  new JArray(Authorization.Challenges.Select(ChallengeJSON)))
                           );

                if (Authorization.Wildcard)
                    json["wildcard"] = true;

                return json;

            }

        }

        private JObject ChallengeJSON(Challenge Challenge)
        {

            var json = new JObject(
                           new JProperty("type",    Challenge.Type),
                           new JProperty("url",     $"{BaseURL}/chall/{Challenge.Id}"),
                           new JProperty("status",  Challenge.Status),
                           new JProperty("token",   Challenge.Token)
                       );

            if (Challenge.Error is not null)
                json["error"] = new JObject(
                                    new JProperty("type",    "urn:ietf:params:acme:error:unauthorized"),
                                    new JProperty("detail",  Challenge.Error),
                                    new JProperty("status",  403)
                                );

            return json;

        }

        #endregion

        #region (private) Responses

        private String NewNonce()
        {
            var nonce = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
            nonces[nonce] = 0;
            return nonce;
        }

        private static HTTPContentType ContentType(String Text)

            => HTTPContentType.TryParse(Text, out var contentType)
                   ? contentType
                   : throw new InvalidOperationException(Text);

        private HTTPResponse Json(HTTPRequest     Request,
                                  HTTPStatusCode  StatusCode,
                                  JObject         JSON,
                                  String?         Location = null,
                                  String?         Link     = null)
        {

            var builder = new HTTPResponse.Builder(Request) {
                              HTTPStatusCode  = StatusCode,
                              ContentType     = HTTPContentType.Application.JSON_UTF8,
                              Content         = Encoding.UTF8.GetBytes(JSON.ToString(Formatting.None))
                          };

            builder.Set("Replay-Nonce", NewNonce());

            if (Location is not null)
                builder.Set("Location", Location);

            if (Link is not null)
                builder.Set("Link", Link);

            return builder.AsImmutable;

        }

        private HTTPResponse Plain(HTTPRequest     Request,
                                   HTTPStatusCode  StatusCode)

            => new HTTPResponse.Builder(Request) {
                   HTTPStatusCode  = StatusCode,
                   CacheControl    = "no-store"
               }.Set("Replay-Nonce", NewNonce()).AsImmutable;

        private HTTPResponse Problem(HTTPRequest  Request,
                                     Int32        Status,
                                     String       Type,
                                     String       Detail,
                                     String?      Location    = null,
                                     JObject?     Extra       = null,
                                     String?      Link        = null,
                                     String?      RetryAfter  = null)
        {

            var nonce = NewNonce();

            if (Type == "badNonce")
                badNonceAnswer = nonce;

            var problem = new JObject(
                              new JProperty("type",    $"urn:ietf:params:acme:error:{Type}"),
                              new JProperty("detail",  Detail),
                              new JProperty("status",  Status)
                          );

            if (Extra is not null)
                problem.Merge(Extra);

            var builder = new HTTPResponse.Builder(Request) {
                       HTTPStatusCode  = HTTPStatusCode.TryParseUInt16((UInt16) Status, out var statusCode) ? statusCode : HTTPStatusCode.BadRequest,
                       ContentType     = ContentType("application/problem+json"),
                       Content         = Encoding.UTF8.GetBytes(problem.ToString(Formatting.None))
                   }.Set("Replay-Nonce", nonce);

            if (Location is not null)
                builder.Set("Location", Location);

            if (Link is not null)
                builder.Set("Link", Link);

            if (RetryAfter is not null)
                builder.Set("Retry-After", RetryAfter);

            return builder.AsImmutable;

        }

        private static T Owned<T>(ConcurrentDictionary<String, T>  Resources,
                                  String                           Id,
                                  VerifiedJWS                      JWS) where T : IOwned

            => Resources.TryGetValue(Id, out var resource)
                   ? resource.Owner == JWS.Account
                         ? resource
                         : throw new ProblemException(403, "unauthorized", "Not this account's.")
                   : throw new ProblemException(404, "malformed", $"No '{Id}'.");

        #endregion


        #region (private) Types

        private sealed record VerifiedJWS(JObject JWK, Account? Account, JObject? Payload, String Algorithm);

        private sealed class ProblemException(Int32 Status, String Type, String Detail) : Exception(Detail)
        {
            public Int32     Status      { get; } = Status;
            public String    Type        { get; } = Type;
            public JObject?  Extra       { get; init; }
            public String?   Link        { get; init; }
            public String?   RetryAfter  { get; init; }
        }

        private interface IOwned
        {
            Account Owner { get; }
        }

        private sealed class Account(String Id, String URL, JObject JWK, String[] Contacts)
        {
            public String    Id        { get; } = Id;
            public String    URL       { get; } = URL;
            public JObject   JWK       { get; set; } = JWK;
            public String[]  Contacts  { get; set; } = Contacts;
            public String    Status    { get; set; } = "valid";
        }

        private sealed class Order(String Id, Account Owner, (String Type, String Value)[] Identifiers, String? Profile) : IOwned
        {
            public String                         Id              { get; } = Id;
            public Account                        Owner           { get; } = Owner;
            public (String Type, String Value)[]  Identifiers     { get; } = Identifiers;
            public String?                        Profile         { get; } = Profile;
            public List<Authorization>            Authorizations  { get; } = [];
            public volatile Boolean               Finalized;
            public volatile String?               CertificateId;
        }

        private sealed class Authorization(String Id, Account Owner, (String Type, String Value) Identifier, Boolean Wildcard) : IOwned
        {
            public String                      Id          { get; } = Id;
            public Account                     Owner       { get; } = Owner;
            public (String Type, String Value) Identifier  { get; } = Identifier;
            public Boolean                     Wildcard    { get; } = Wildcard;
            public String                      Status      { get; set; } = "pending";
            public List<Challenge>             Challenges  { get; } = [];
        }

        private sealed class Challenge(String Id, Authorization Authorization, String Type, String Token) : IOwned
        {
            public String         Id             { get; } = Id;
            public Authorization  Authorization  { get; } = Authorization;
            public Account        Owner          => Authorization.Owner;
            public String         Type           { get; } = Type;
            public String         Token          { get; } = Token;
            public String         Status         { get; set; } = "pending";
            public String?        Error          { get; set; }
        }

        private sealed record Issued(String Id, Account Owner, X509Certificate2 Certificate, String Pem) : IOwned;

        #endregion


        #region DisposeAsync()

        /// <summary>
        /// Stop the server.
        /// </summary>
        public async ValueTask DisposeAsync()
        {
            validationClient.Dispose();
            await httpServer.DisposeAsync();
            rootKey.Dispose();
            intermediateKey.Dispose();
        }

        #endregion

    }

}
