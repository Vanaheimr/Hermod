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

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP3.Qpack
{

    /// <summary>
    /// The QPACK static table (RFC 9204, appendix A). 99 entries (index 0..98).
    /// </summary>
    internal static partial class QpackStaticTable
    {
        internal static readonly (string Name, string Value)[] Entries =
        [
            (":authority", ""),
            (":path", "/"),
            ("age", "0"),
            ("content-disposition", ""),
            ("content-length", "0"),
            ("cookie", ""),
            ("date", ""),
            ("etag", ""),
            ("if-modified-since", ""),
            ("if-none-match", ""),
            ("last-modified", ""),
            ("link", ""),
            ("location", ""),
            ("referer", ""),
            ("set-cookie", ""),
            (":method", "CONNECT"),
            (":method", "DELETE"),
            (":method", "GET"),
            (":method", "HEAD"),
            (":method", "OPTIONS"),
            (":method", "POST"),
            (":method", "PUT"),
            (":scheme", "http"),
            (":scheme", "https"),
            (":status", "103"),
            (":status", "200"),
            (":status", "304"),
            (":status", "404"),
            (":status", "503"),
            ("accept", "*/*"),
            ("accept", "application/dns-"),
            ("accept-encoding", "gzip, deflate, br"),
            ("accept-ranges", "bytes"),
            ("access-control-allow-headers", "cache-control"),
            ("access-control-allow-headers", "content-type"),
            ("access-control-allow-origin", "*"),
            ("cache-control", "max-age=0"),
            ("cache-control", "max-age=2592000"),
            ("cache-control", "max-age=604800"),
            ("cache-control", "no-cache"),
            ("cache-control", "no-store"),
            ("cache-control", "public, max-"),
            ("content-encoding", "br"),
            ("content-encoding", "gzip"),
            ("content-type", "application/dns-"),
            ("content-type", "application/"),
            ("content-type", "application/json"),
            ("content-type", "application/x-www-"),
            ("content-type", "image/gif"),
            ("content-type", "image/jpeg"),
            ("content-type", "image/png"),
            ("content-type", "text/css"),
            ("content-type", "text/html;"),
            ("content-type", "text/plain"),
            ("content-type", "text/"),
            ("range", "bytes=0-"),
            ("strict-transport-security", "max-age=31536000"),
            ("strict-transport-security", "max-age=31536000;"),
            ("strict-transport-security", "max-age=31536000;"),
            ("vary", "accept-encoding"),
            ("vary", "origin"),
            ("x-content-type-options", "nosniff"),
            ("x-xss-protection", "1; mode=block"),
            (":status", "100"),
            (":status", "204"),
            (":status", "206"),
            (":status", "302"),
            (":status", "400"),
            (":status", "403"),
            (":status", "421"),
            (":status", "425"),
            (":status", "500"),
            ("accept-language", ""),
            ("access-control-allow-credentials", "FALSE"),
            ("access-control-allow-credentials", "TRUE"),
            ("access-control-allow-headers", "*"),
            ("access-control-allow-methods", "get"),
            ("access-control-allow-methods", "get, post, options"),
            ("access-control-allow-methods", "options"),
            ("access-control-expose-headers", "content-length"),
            ("access-control-request-headers", "content-type"),
            ("access-control-request-method", "get"),
            ("access-control-request-method", "post"),
            ("alt-svc", "clear"),
            ("authorization", ""),
            ("content-security-policy", "script-src 'none';"),
            ("early-data", "1"),
            ("expect-ct", ""),
            ("forwarded", ""),
            ("if-range", ""),
            ("origin", ""),
            ("purpose", "prefetch"),
            ("server", ""),
            ("timing-allow-origin", "*"),
            ("upgrade-insecure-requests", "1"),
            ("user-agent", ""),
            ("x-forwarded-for", ""),
            ("x-frame-options", "deny"),
            ("x-frame-options", "sameorigin"),
        ];
    }

}
