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

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.HTTP3;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Connection;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Ech;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Handshake;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP3.Security;

/// <summary>
/// Encrypted Client Hello (RFC 9849) over QUIC: the outcome reaches the connections - on the
/// client what became of ECH and what to retry with, on the server whether it decrypted and the
/// name the client really asked for - and a client that ends a handshake with ech_required closes
/// the connection with CRYPTO_ERROR 0x179 (RFC 9001 §4.8: 0x100 + the alert).
/// </summary>
[TestFixture]
public class EncryptedClientHelloTests
{

    private const string SecretName = "secret.example";
    private const string PublicName = "public.example";

    private static ServerCertificate Certificate(params string[] names)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={names[0]}", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        foreach (string name in names)
            san.AddDnsName(name);
        request.CertificateExtensions.Add(san.Build());
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return ServerCertificate.From(request.CreateSelfSigned(now.AddDays(-1), now.AddDays(30)));
    }

    private static (QuicClientConnection Client, QuicServerConnection Server) Handshake(
        ServerCertificate certificate, EchServerOptions? serverEch, IReadOnlyList<EchConfig> clientEch)
    {
        var server = new QuicServerConnection(certificate, ech: serverEch);
        var client = new QuicClientConnection(SecretName,
                                              certificateValidation: new CertificateValidationOptions { CustomTrustRoots = [certificate.Certificate] },
                                              echConfigs: clientEch);
        client.Start();
        for (int round = 0; round < 20; round++)
        {
            foreach (byte[] datagram in client.GetDatagramsToSend()) server.ProcessDatagram(datagram);
            foreach (byte[] datagram in server.GetDatagramsToSend()) client.ProcessDatagram(datagram);
        }
        return (client, server);
    }

    [Test]
    public void AcceptedEch_CompletesTheQuicHandshake_ForTheSecretName()
    {
        using ServerCertificate certificate = Certificate(SecretName, PublicName);
        EchServerKey key = EchServerKey.Generate(1, PublicName);

        var (client, server) = Handshake(certificate, new EchServerOptions { Keys = [key] }, [key.Config]);

        Assert.That(client.HandshakeComplete && server.HandshakeComplete, Is.True);
        Assert.That(client.EchStatus, Is.EqualTo(EchStatus.Accepted));
        Assert.That(server.EchAccepted, Is.True);
        Assert.That(server.RequestedServerName, Is.EqualTo(SecretName));
    }

    [Test]
    public void ARejectedEch_ClosesTheConnectionWithEchRequired_AndLeavesTheRetryConfigs()
    {
        using ServerCertificate certificate = Certificate(SecretName, PublicName);
        EchServerKey stale = EchServerKey.Generate(1, PublicName);
        EchServerKey current = EchServerKey.Generate(2, PublicName);

        var (client, server) = Handshake(certificate, new EchServerOptions { Keys = [current] }, [stale.Config]);

        Assert.That(client.HandshakeComplete, Is.False);
        Assert.That(client.EchStatus, Is.EqualTo(EchStatus.Rejected));
        Assert.That(client.LocalCloseErrorCode, Is.EqualTo(0x100UL + (ulong)TlsAlert.EchRequired));
        Assert.That(server.PeerCloseFrame?.ErrorCode, Is.EqualTo(0x100UL + (ulong)TlsAlert.EchRequired));
        Assert.That(server.EchAccepted, Is.False);
        Assert.That(server.RequestedServerName, Is.EqualTo(PublicName));

        Assert.That(client.EchRetryConfigs?.Select(config => config.ConfigId), Is.EqualTo(new byte[] { 2 }));
    }

    [Test]
    public async Task AnHttp3Request_GoesThroughWithEch_OverUdp()
    {
        using ServerCertificate certificate = Certificate(SecretName, PublicName);
        EchServerKey key = EchServerKey.Generate(1, PublicName);

        await using var server = new Http3Server(certificate,
                                                 request => new Http3Response { Status = 200, Body = Encoding.UTF8.GetBytes("hello") },
                                                 port: IPPort.Zero,
                                                 ech: new EchServerOptions { Keys = [key] });
        server.Start();

        // The client has the list as it would come out of the server's HTTPS record.
        Assert.That(EchConfigList.TryParse(new EchServerOptions { Keys = [key] }.EncodeConfigList(), out List<EchConfig> published), Is.True);

        await using var client = new Http3Client("localhost", server.Port,
                                                 new CertificateValidationOptions { CustomTrustRoots = [certificate.Certificate] },
                                                 serverName: SecretName,
                                                 echConfigs: published);
        await client.ConnectAsync(TimeSpan.FromSeconds(10));
        Http3Response response = await client.GetAsync("/").WaitAsync(TimeSpan.FromSeconds(10));

        Assert.That(response.Status, Is.EqualTo(200));
        Assert.That(Encoding.UTF8.GetString(response.Body), Is.EqualTo("hello"));
        Assert.That(client.Connection.EchStatus, Is.EqualTo(EchStatus.Accepted));
    }

}
