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

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Client
{

    /// <summary>
    /// What a client's host-key check decided on one connection, for its audit. The check itself runs in
    /// the middle of the key exchange and cannot wait for a sink, so what it decided is kept, and recorded
    /// as soon as the key exchange is over.
    /// </summary>
    internal sealed class SshHostKeyAudit(ISshAuditSink          Sink,
                                          String                 Server,
                                          Func<Byte[], Boolean>  VerifyHostKey)
    {

        #region Data

        private SshAuditEvent?  outcome;

        // Why the certificate was not trusted whose key is asked about next.
        private String?         certificateRejected;

        #endregion


        #region Verify(HostKey)

        /// <summary>
        /// The check, as the key exchange asks it: with the host key or certificate the server showed, and
        /// where that certificate is not trusted, once more with the key it certifies.
        /// </summary>
        public Boolean Verify(Byte[] HostKey)
        {

            var certificate  = SshCertificate.TryParse(HostKey, out var parsed) ? parsed : null;
            var fingerprint  = SshFingerprint.Sha256(certificate?.SubjectPublicKey ?? HostKey);
            var authority    = certificate is not null ? SshFingerprint.Sha256(certificate.SignatureKey) : null;

            HostKeyDecision decision;

            try
            {
                decision = HostKeyPolicy.DecisionOf(VerifyHostKey, HostKey);
            }
            catch (Exception exception)
            {
                outcome = new HostKeyRejectedEvent(DateTimeOffset.UtcNow, fingerprint, $"the check failed: {exception.GetType().Name}: {exception.Message}") {
                              CertificateAuthority = authority
                          };
                throw;
            }

            if (decision.Accepted)
            {
                outcome = new HostKeyAcceptedEvent(DateTimeOffset.UtcNow, fingerprint, decision.Source ?? "") {
                              CertificateAuthority = authority
                          };
                return true;
            }

            var reason = decision.Source is null
                             ? decision.Reason ?? ""
                             : $"{decision.Source}: {decision.Reason}";

            outcome = new HostKeyRejectedEvent(DateTimeOffset.UtcNow,
                                               fingerprint,
                                               certificateRejected is null
                                                   ? reason
                                                   : $"{certificateRejected}; its key alone: {reason}") {
                          CertificateAuthority = authority ?? (outcome as HostKeyRejectedEvent)?.CertificateAuthority
                      };

            if (certificate is not null)
                certificateRejected = reason;

            return false;

        }

        #endregion

        #region GrantAsync(CancellationToken)

        /// <summary>
        /// Record the host key that was accepted. A client must not sign in where this throws.
        /// </summary>
        /// <exception cref="SshAuditException">The sink failed to record it.</exception>
        public async ValueTask GrantAsync(CancellationToken CancellationToken)
        {
            if (outcome is not null &&
                await SshAudit.GrantAsync(Sink, outcome, "host key", Server, CancellationToken).ConfigureAwait(false) is Exception exception)
                throw new SshAuditException($"That the host key of {Server} was accepted could not be recorded.", exception);
        }

        #endregion

        #region RecordAsync()

        /// <summary>
        /// The key exchange failed: record what was decided about the host key, where it came to that.
        /// </summary>
        /// <remarks>
        /// Not cancelled with the connecting: that may be what failed it, and the key was trusted all the same.
        /// </remarks>
        public ValueTask RecordAsync()

            => outcome is null
                   ? ValueTask.CompletedTask
                   : SshAudit.RecordAsync(Sink, outcome);

        #endregion

    }

}
