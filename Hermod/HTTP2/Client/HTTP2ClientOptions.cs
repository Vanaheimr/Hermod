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

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP2
{

    using System.Net.Security;

    using org.GraphDefined.Vanaheimr.Hermod.HTTP;


    /// <summary>
    /// Robustness knobs for an <see cref="HTTP2ClientConnection"/>: how hard to try
    /// on the client's behalf before surfacing a failure, and how to detect a dead
    /// connection.
    /// </summary>
    public sealed record HTTP2ClientOptions
    {

        /// <summary>
        /// Maximum automatic retries of a request the server <i>refused</i>
        /// (RST_STREAM / REFUSED_STREAM), re-issued on a fresh stream of the same
        /// connection. A refusal guarantees the request was never processed
        /// (RFC 9113, Section 8.1), so retrying it is side-effect-safe.
        /// </summary>
        public int      MaxRefusedStreamRetries { get; init; } = 2;

        /// <summary>
        /// The DNS client a host name is resolved with, never the resolver of the operating
        /// system: an IP address or "localhost" needs none, and a host name without one is
        /// refused with a <see cref="DNS.NameResolutionException"/>.
        /// </summary>
        public DNS.IDNSClient? DNSClient        { get; init; }

        /// <summary>
        /// When greater than zero, send a PING after this much inactivity to check
        /// the connection is still alive. Zero (the default) disables keepalive.
        /// </summary>
        public TimeSpan KeepAliveInterval       { get; init; } = TimeSpan.Zero;

        /// <summary>
        /// With keepalive enabled, tear the connection down if no PING ACK returns
        /// within this long — the peer (or the path) has gone silent.
        /// </summary>
        public TimeSpan KeepAliveTimeout        { get; init; } = TimeSpan.FromSeconds(10);

        /// <summary>
        /// The time provider used for keep-alive pacing, liveness tracking and
        /// cache-age calculations. Inject a test clock for deterministic tests.
        /// </summary>
        public TimeProvider TimeProvider        { get; init; } = TimeProvider.System;

        /// <summary>
        /// Cap on CONTINUATION frames per response header block. A server flooding
        /// the client with CONTINUATION frames is the same CVE-2024-27316 class the
        /// server guards against inbound — mirrored here.
        /// </summary>
        public int      MaxContinuationFrames   { get; init; } = 64;

        /// <summary>
        /// Decides whether a TLS 1.2 cipher suite the server negotiated is
        /// unacceptable for HTTP/2, in which case the connection is refused instead
        /// of used (RFC 9113, Section 9.2.2 — the requirement is on "a deployment",
        /// so it binds the client too). Null (the default) applies the RFC's own
        /// rule, <see cref="HTTP2CipherSuites.IsBlocklisted(TlsCipherSuite)"/>; pass
        /// <c>_ => false</c> to reach a server stuck on a legacy suite, or a
        /// stricter predicate of your own. Only consulted for TLS 1.2 — every
        /// TLS 1.3 suite qualifies, and h2c has no TLS at all.
        /// </summary>
        public Func<TlsCipherSuite, Boolean>? IsBlocklistedCipherSuite { get; init; }

        /// <summary>
        /// Advertise <c>accept-encoding: br, zstd, gzip, deflate</c> on requests that do
        /// not already carry one, and transparently decode the
        /// <c>content-encoding</c> of the responses that come back (RFC 9110,
        /// Section 8.4). Off by default: it changes what goes out on the wire and
        /// what the caller gets back, so it is the caller's decision, not ours.
        /// </summary>
        public bool     AutomaticDecompression  { get; init; }

        /// <summary>
        /// Ceiling on a decoded response body, enforced *during* decompression.
        /// A few kilobytes of gzip can expand to gigabytes, so a client that
        /// decodes automatically needs a bound just as much as a server that
        /// buffers request bodies: <see cref="MaxResponseBodySize"/> bounds the
        /// body as it arrives, this bounds what decoding makes of it, with the
        /// same 16 MiB default.
        /// </summary>
        public long     MaxDecodedBodySize      { get; init; } = 16 * 1024 * 1024;

        /// <summary>
        /// Ceiling on the body of a buffered response — one that
        /// <see cref="HTTP2ClientConnection.SendRequestAsync"/> collects whole
        /// before it hands it over — in DATA octets as they arrive, padding not
        /// counted, before any decoding. Nobody reads such a body before it has
        /// ended, so the client gives back the flow-control window of what it
        /// takes in at once, and without a bound a server could make it hold as
        /// much as it cares to send. The client-side counterpart of the server's
        /// <c>MaxRequestBodySize</c>, with its 16 MiB default.
        ///
        /// The DATA frame that would take the body past it is not taken in: the
        /// response fails with an <see cref="HTTP2ResponseTooLargeException"/>,
        /// and the stream is reset with RST_STREAM CANCEL. A response that
        /// declares a content-length above it fails the same way at its HEADERS,
        /// before any of its body arrives — unless it can have no body at all, as
        /// the answer to a HEAD request, a 204 or a 304 (RFC 9113, Section 8.1.1).
        /// The connection goes on: the refused frame, and whatever the server had
        /// sent on the stream before it read the RST_STREAM, still go back to the
        /// connection's window.
        ///
        /// Streamed responses (<see cref="HTTP2ClientConnection.StartStreamingRequestAsync"/>,
        /// <see cref="HTTP2ClientConnection.DownloadAsync"/>) and tunnels are not
        /// buffered, and not bound by this.
        /// </summary>
        public long     MaxResponseBodySize     { get; init; } = 16 * 1024 * 1024;

        /// <summary>
        /// Ask for an RFC 9530 digest on every request (<c>want-content-digest</c>)
        /// and check the <c>Content-Digest</c> of the responses that carry one — a
        /// content-integrity check on the bytes themselves, which TLS does not give
        /// you: it protects the hop, not the object, and says nothing about what a
        /// gateway, a cache, or a disk did to the representation in between.
        ///
        /// The check runs on the octets as they arrived, before any
        /// <see cref="AutomaticDecompression"/> — that is what the digest describes.
        /// A disagreement fails the response with an
        /// <see cref="HTTPDigestMismatchException"/> rather than handing back bytes
        /// the caller explicitly asked to have verified; everything else is reported
        /// on <see cref="HTTP2Response.DigestVerification"/>, where "there was no
        /// digest" stays distinguishable from "it matched".
        ///
        /// Off by default: it puts a field on the wire and can turn a delivered
        /// response into an exception, so it is the caller's decision.
        /// </summary>
        public bool     VerifyDigests           { get; init; }

        /// <summary>
        /// Credentials to answer a <c>401 Unauthorized</c> with (RFC 9110, Section
        /// 11): the request is re-issued once, carrying an <c>Authorization</c>
        /// field built from the server's <c>WWW-Authenticate</c> challenge — Digest
        /// preferred, then Bearer, then Token, then Basic. Null (the default)
        /// leaves the 401 to the caller.
        ///
        /// Nothing is ever sent preemptively: credentials go out only in answer to
        /// a challenge, and only to the origin that issued it (the retry re-sends
        /// the very same request, so the authority cannot change underneath it).
        /// </summary>
        public HTTPClientCredentials? Credentials { get; init; }

        /// <summary>
        /// Where the cookies of the responses are kept, and those of the requests
        /// come from (RFC 6265 and draft-ietf-httpbis-rfc6265bis-22). Null, the
        /// default, keeps none: <c>set-cookie</c> is the caller's to read then.
        ///
        /// Every request takes part — buffered, streamed, the opening one of a
        /// WebSocket, each hop of a redirect and the one that answers a 401 —
        /// except a plain CONNECT. Two do not get cookies, and the response's are
        /// stored all the same: one whose caller sends a <c>cookie</c> field of
        /// its own, which goes out as it is, and a TRACE, which would have them
        /// echoed (RFC 9110, Section 9.3.8).
        ///
        /// Several connections can share a jar, and those of an
        /// <see cref="HTTP2ClientPool"/> do. It is safe for that, and gives a
        /// cookie only to the hosts and paths it was set for.
        ///
        /// A server that sets many large cookies makes the requests to it large.
        /// One whose header list is over the server's own MAX_HEADER_LIST_SIZE is
        /// refused before it is sent, as any such request is.
        /// </summary>
        public HTTPCookieJar? CookieJar         { get; init; }

        /// <summary>
        /// Maximum redirection hops to follow automatically (RFC 9110, Section 15.4).
        /// Zero (the default) returns the 3xx to the caller.
        ///
        /// Only redirects that stay on this connection's own origin are followed: a
        /// connection speaks to the origin it connected to, and pooling here is
        /// single-origin by design, so a cross-origin <c>Location</c> is handed back
        /// unfollowed rather than turning the connection into a multi-origin client.
        /// That boundary is also what makes automatic following safe with
        /// <see cref="Credentials"/> — no hop can carry an <c>Authorization</c> header
        /// to an origin that did not ask for it.
        /// </summary>
        public int      MaxRedirects            { get; init; }

        /// <summary>
        /// The connection-level receive window granted to the server: at least
        /// RFC 9113's 65 535 octets, four stream windows (4 MiB) by default, as on
        /// the server (see <see cref="HTTP2FlowControl"/>).
        ///
        /// The client gives back the connection window of what it receives at
        /// once, whether the application has read it or not. So this bounds what
        /// the server can have in flight on the connection, across all streams —
        /// how much flows per round trip — and not what the client holds for a
        /// tunnel or a streamed response the application does not read: that the
        /// stream window bounds, which goes back only as it is read.
        /// </summary>
        public Int32    ConnectionWindowSize
        {
            get => connectionWindowSize;
            init => connectionWindowSize = HTTP2FlowControl.CheckConnectionWindowSize(value, nameof(ConnectionWindowSize));
        }

        private readonly Int32 connectionWindowSize = HTTP2FlowControl.DefaultConnectionWindowSize;

        /// <summary>
        /// The default options.
        /// </summary>
        public static readonly HTTP2ClientOptions Default = new();

    }

}
