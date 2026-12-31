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

namespace org.GraphDefined.Vanaheimr.Hermod.SSH
{

    /// <summary>
    /// How the server writes its audit events: what it grants is granted only once it is recorded, and
    /// what it merely reports is reported as far as the sink takes it.
    /// </summary>
    /// <remarks>
    /// This makes the choice between accountability and availability the sink's. One that throws says
    /// that nothing is to happen unrecorded: nobody signs in, no command, shell, subsystem or forwarding
    /// starts, and no file is opened or changed over SFTP, while it does. One that must never be in the way does not throw -
    /// <see cref="BoundedAuditSink"/> does not, and counts what it lost.
    /// </remarks>
    internal static class SshAudit
    {

        #region RecordAsync(Sink, Event, CancellationToken = default)

        /// <summary>
        /// Report something that has happened, or was refused, whatever becomes of the report. A sink that
        /// fails, at once or later, takes nothing with it.
        /// </summary>
        public static async ValueTask RecordAsync(ISshAuditSink?     Sink,
                                                  SshAuditEvent      Event,
                                                  CancellationToken  CancellationToken   = default)
        {

            if (Sink is null)
                return;

            try
            {
                await Sink.WriteAsync(Event, CancellationToken).ConfigureAwait(false);
            }
            catch
            { }

        }

        #endregion

        #region GrantAsync(Sink, Event, PolicyType, Target, CancellationToken = default)

        /// <summary>
        /// Record something about to be granted. Where this answers with an exception, it is not recorded
        /// and must not be granted.
        /// </summary>
        /// <remarks>
        /// The refusal is reported like any other, with why: a sink that failed only for a moment then has
        /// it, and an operator finds out why somebody was turned away.
        /// </remarks>
        /// <param name="Sink">The sink; without one there is nothing to record, and everything is granted.</param>
        /// <param name="Event">What is about to be granted.</param>
        /// <param name="PolicyType">What a refusal is reported as.</param>
        /// <param name="Target">What a refusal is about.</param>
        /// <param name="CancellationToken">Ends the wait for the sink.</param>
        /// <returns>Null where it is recorded, otherwise what the sink failed with.</returns>
        public static async ValueTask<Exception?> GrantAsync(ISshAuditSink?     Sink,
                                                             SshAuditEvent      Event,
                                                             String             PolicyType,
                                                             String             Target,
                                                             CancellationToken  CancellationToken   = default)
        {

            if (Sink is null)
                return null;

            try
            {
                await Sink.WriteAsync(Event, CancellationToken).ConfigureAwait(false);
                return null;
            }
            catch (Exception exception) when (exception is not OperationCanceledException || !CancellationToken.IsCancellationRequested)
            {

                await RecordAsync(Sink,
                                  new PolicyDeniedEvent(DateTimeOffset.UtcNow, PolicyType, Target, $"not recorded: {exception.GetType().Name}: {exception.Message}"),
                                  CancellationToken).ConfigureAwait(false);

                return exception;

            }

        }

        #endregion

    }


    /// <summary>
    /// Thrown where somebody authenticated and is not let in, or where a client accepted a host key and does
    /// not sign in, because the audit sink failed to record it.
    /// </summary>
    public sealed class SshAuditException : Exception
    {

        /// <summary>
        /// Create a new audit exception.
        /// </summary>
        /// <param name="Message">What was not recorded.</param>
        /// <param name="InnerException">What the sink failed with.</param>
        public SshAuditException(String Message, Exception InnerException)
            : base(Message, InnerException)
        { }

    }

}
