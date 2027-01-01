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
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.Server
{

    /// <summary>
    /// PLAIN authentication (RFC 4616)
    /// Format: Base64(authzid NUL authcid NUL password)
    /// </summary>
    public sealed class PlainAuthHandler(IUserStore userStore, ILogger logger) : AuthHandler
    {
        public override string MechanismName => "PLAIN";

        public override async Task<AuthResponse> ProcessAsync(string? clientResponse, CancellationToken ct = default)
        {
            // No response yet: the empty challenge asks for the message. An empty response is
            // not that - it is the client's message (RFC 4422 §3: the response to the empty
            // challenge), and RFC 4616 §2 has "a single message", which is never empty: it is
            // malformed and answered with the outcome, not with another empty challenge.
            if (clientResponse is null)
                return new AuthResponse(AuthResult.Continue, Challenge: "");

            try
            {
                if (!TryDecode(clientResponse, out var decoded))
                    return Undecodable;

                var parts = decoded.Split('\0');

                // RFC 4616 §2: message = [authzid] UTF8NUL authcid UTF8NUL passwd, and "the NUL
                // (U+0000) character MUST NOT appear in authzid, authcid, or passwd productions":
                // two NULs, three parts. A third NUL makes no password of what comes before it -
                // the message is malformed, as one with a single NUL is.
                if (parts.Length != 3)
                {
                    logger.Log(LogLevel.Warning, "PLAIN auth: Invalid format");
                    return new AuthResponse(AuthResult.Fail, ErrorCode: "535 5.7.8 Authentication failed");
                }

                var authzid = parts[0];  // Authorization identity (often empty)
                var authcid = parts[1];  // Authentication identity (username)
                var password = parts[2];

                // RFC 4616 §2: "The presented authentication identity and password strings, as well as
                // the database authentication identity and password strings, are to be prepared before
                // being used in the verification process", with SASLprep, and "if preparation fails or
                // results in an empty string, verification SHALL fail" - the name here, as SCRAM does
                // (RFC 5802 §5.1), the password where it is compared.
                if (SaslPrep.Prepare(authcid) is not { Length: > 0 } username)
                {
                    logger.Log(LogLevel.Warning, "PLAIN auth: a user name that cannot be prepared (RFC 4013)");
                    return new AuthResponse(AuthResult.Fail, ErrorCode: "535 5.7.8 Authentication credentials invalid");
                }

                // The password is the authentication identity's (RFC 4616 §2). Acting as somebody
                // else - an authzid of another - is nothing this server grants: refused, instead of
                // checking that password against the other's, as it was. RFC 4954 §4: both sides
                // "SHOULD (*) use the [SASLprep] profile [...] to prepare these names for transmission
                // or comparison", and one whose preparation "fails or results in an empty string" is
                // refused - it is no user name's equal either.
                if (!string.IsNullOrEmpty(authzid) &&
                    !String.Equals(SaslPrep.Prepare(authzid), username, StringComparison.OrdinalIgnoreCase))
                {
                    logger.Log(LogLevel.Warning, $"PLAIN auth: '{username}' asked to act as '{authzid}' - refused");
                    return new AuthResponse(AuthResult.Fail, ErrorCode: "535 5.7.8 Authentication credentials invalid");
                }

                Boolean valid;
                try
                {
                    valid = await userStore.ValidatePasswordAsync(username, password, ct);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.Log(LogLevel.Error, $"PLAIN auth: the user store failed: {ex.Message}");
                    return TemporaryFailure;
                }

                if (valid)
                {
                    logger.Log(LogLevel.Info, $"PLAIN auth: User '{username}' authenticated");
                    return new AuthResponse(AuthResult.Success, Username: username);
                }

                logger.Log(LogLevel.Warning, $"PLAIN auth: Invalid credentials for '{username}'");
                return new AuthResponse(AuthResult.Fail, ErrorCode: "535 5.7.8 Authentication credentials invalid");
            }
            catch (Exception ex)
            {
                logger.Log(LogLevel.Warning, $"PLAIN auth error: {ex.Message}");
                return new AuthResponse(AuthResult.Fail, ErrorCode: "535 5.7.8 Authentication failed");
            }
        }
    }

}
