/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Hermod <https://www.github.com/Vanaheimr/Hermod>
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

using System.Text.Json;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// What the DMARC aggregate reports are made of (RFC 7489 §7.2) is on disk once a server has
    /// stopped: the process may end then, and whoever stopped it may take the directory away.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        /// <summary>
        /// A DNS that answers a question for a DMARC record only when it is let.
        /// </summary>
        private sealed class HeldDNS(IDNSClient DNS) : IDNSClient
        {

            private readonly TaskCompletionSource  asked     = new (TaskCreationOptions.RunContinuationsAsynchronously);
            private readonly TaskCompletionSource  released  = new (TaskCreationOptions.RunContinuationsAsynchronously);

            /// <summary>
            /// Completes when the DMARC record has been asked for.
            /// </summary>
            public Task Asked
                => asked.Task;

            public void Release()
                => released.TrySetResult();

            private async Task HoldAsync(String Name)
            {
                if (Name.StartsWith("_dmarc.", StringComparison.OrdinalIgnoreCase))
                {
                    asked.TrySetResult();
                    await released.Task;
                }
            }

            public async Task<DNSInfo> Query(DomainName DomainName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                             Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
            {
                await HoldAsync(DomainName.FullName);
                return await DNS.Query(DomainName, ResourceRecordTypes, Timeout, RecursionDesired, ForceUpdate, CancellationToken);
            }

            public async Task<DNSInfo> Query(DNSServiceName DNSServiceName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                             Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
            {
                await HoldAsync(DNSServiceName.FullName);
                return await DNS.Query(DNSServiceName, ResourceRecordTypes, Timeout, RecursionDesired, ForceUpdate, CancellationToken);
            }

            public void Dispose() { }

            public ValueTask DisposeAsync()
                => ValueTask.CompletedTask;

            public override String ToString()
                => "a DNS that is held";

        }


        [Test]
        public async Task A_message_evaluated_while_the_server_stops_is_counted_once_it_has_stopped()
        {

            var directory          = "";
            var dns                = new HeldDNS(new TxtDNS(("_dmarc.client.example", "v=DMARC1; p=none; rua=mailto:dmarc@client.example")));
            await using var server = new Server(DNS:        dns,
                                                WithQueue:  true,
                                                Configure:  config => {
                                                                directory = config.MailStoragePath;
                                                                return config with { EnableDmarcReporting = true };
                                                            });

            using var wire         = await server.ConnectAsync();

            try
            {

                await OpenTransaction(wire);
                Assert.That(await wire.CommandAsync("DATA"), Is.EqualTo(354));
                await wire.SendAsync("From: sender@client.example\r\nSubject: the last one\r\n\r\nbody\r\n.\r\n");

                await dns.Asked.WaitAsync(TimeSpan.FromSeconds(10));

                // The loop that writes the state is told to end now; the session is not through.
                var stopping = server.StopAsync();
                await Task.Delay(250);
                Assert.That(stopping.IsCompleted, Is.False, "the server waits for the session");

                dns.Release();
                await stopping.WaitAsync(TimeSpan.FromSeconds(10));

            }
            finally
            {
                dns.Release();
            }

            var state = Path.Combine(directory, "dmarc-reports", "aggregate-state.json");
            Assert.That(File.Exists(state), Is.True, "the count is on disk when the server has stopped");

            using var windows  = JsonDocument.Parse(await File.ReadAllTextAsync(state));
            var window         = windows.RootElement.EnumerateObject().Single().Value;

            Assert.Multiple(() => {
                Assert.That(window.GetProperty("PolicyDomain").GetString(),                                              Is.EqualTo("client.example"));
                Assert.That(window.GetProperty("Rows").EnumerateObject().Single().Value.GetProperty("Count").GetInt32(), Is.EqualTo(1));
            });

        }


        [Test]
        public async Task A_server_that_has_stopped_writes_no_more()
        {

            // Whether the state was written before or after Stop returned was a matter of which
            // thread came first: often before, so once is not enough to ask.
            for (var i = 0; i < 25; i++)
            {

                var directory  = "";
                var server     = new Server(DNS:        new TxtDNS(("_dmarc.client.example", "v=DMARC1; p=none")),
                                            WithQueue:  true,
                                            Configure:  config => {
                                                            directory = config.MailStoragePath;
                                                            return config with { EnableDmarcReporting = true };
                                                        });

                await using (server)
                {

                    Assert.That((await SendToAll(server, "sender@client.example", "sender@client.example", "alice@hermod.test")).Code, Is.EqualTo(250));

                    await server.StopAsync();
                    Assert.That(File.Exists(Path.Combine(directory, "dmarc-reports", "aggregate-state.json")), Is.True, $"written when the server has stopped, server {i + 1}");

                }

                Assert.That(Directory.Exists(directory), Is.False, $"the directory of server {i + 1} is gone");

            }

        }

    }

}
