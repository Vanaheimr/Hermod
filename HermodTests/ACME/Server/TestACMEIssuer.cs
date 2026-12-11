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

using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.ACME.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.ACME.Server
{

    using IPAddress = System.Net.IPAddress;

    /// <summary>
    /// An issuer of the tests for <see cref="ACMEServer"/>: one root, which
    /// signs what the server asks it to, keeps it in memory, and can be told
    /// to sign nothing, to refuse a CSR, or to fail as a full disk would.
    /// </summary>
    public sealed class TestACMEIssuer : IACMEIssuer, IDisposable
    {

        #region Data

        public const String RootName = "Hermod Test ACME Server Root";

        private readonly ECDsa                                    rootKey;
        private readonly ConcurrentDictionary<String, Issued>     issued = new ();

        private sealed record Issued(X509Certificate2 Certificate, String SignedFor, Byte[] SerialNumber)
        {
            public DateTimeOffset?  RevokedAt  { get; set; }
            public Int32?           Reason     { get; set; }
        }

        #endregion

        #region Properties

        public X509Certificate2  Root          { get; }

        /// <summary>Why the issuer signs nothing now, or null where it signs.</summary>
        public String?           SignsNothing  { get; set; }

        /// <summary>Why it refuses every CSR, or null where it signs them.</summary>
        public String?           RefusesCSRs   { get; set; }

        /// <summary>Whether what it signs or revokes is not kept, as on a full disk.</summary>
        public Boolean           DiskFull      { get; set; }

        /// <summary>The profiles it was asked to sign as, in the order asked.</summary>
        public ConcurrentQueue<ACMEServerProfile>  SignedAs  { get; } = new ();

        #endregion

        public TestACMEIssuer()
        {

            rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            var request = new CertificateRequest($"CN={RootName}", rootKey, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

            Root = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));

        }

        #region IACMEIssuer

        public Boolean TryCheck(ACMEServerProfile                            Profile,
                                String                                       Where,
                                [NotNullWhen(true)]  out ACMEServerProfile?  Checked,
                                [NotNullWhen(false)] out String?             Error)
        {

            Checked = null;
            Error   = null;

            if (!Profile.Issuer.Equals("test", StringComparison.OrdinalIgnoreCase))
            {
                Error = $"The \"issuer\" of {Where} is \"test\": there is no other.";
                return false;
            }

            if (Profile.Profile is not ("server" or "client"))
            {
                Error = $"The \"profile\" of {Where} is \"server\" or \"client\".";
                return false;
            }

            Checked = Profile with { Issuer = "test" };
            return true;

        }

        public String? WhyNot(ACMEServerProfile Profile)
            => SignsNothing;

        public String InWords(ACMEServerProfile Profile)
            => Profile.Profile + " certificate";

        public String NameOf(ACMEServerProfile Profile)
            => RootName;

        public Boolean TryIssue(ACMEServerProfile                                Profile,
                                Byte[]                                           CSR,
                                String                                           CommonName,
                                IReadOnlyList<String>                            Names,
                                String                                           SignedFor,
                                [NotNullWhen(true)]  out ACMEIssuedCertificate?  Certificate,
                                [NotNullWhen(false)] out String?                 Error,
                                out Boolean                                      NotSaved)
        {

            Certificate = null;
            Error       = null;
            NotSaved    = false;

            SignedAs.Enqueue(Profile);

            if (RefusesCSRs is not null)
            {
                Error = RefusesCSRs;
                return false;
            }

            var csr     = CertificateRequest.LoadSigningRequest(CSR, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default);
            var request = new CertificateRequest(new X500DistinguishedName($"CN={CommonName}"), csr.PublicKey, HashAlgorithmName.SHA256);
            var san     = new SubjectAlternativeNameBuilder();

            foreach (var name in Names)
            {
                if (IPAddress.TryParse(name, out var address))
                    san.AddIpAddress(address);
                else
                    san.AddDnsName(name);
            }

            request.CertificateExtensions.Add(san.Build());
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid(Profile.Profile == "client" ? "1.3.6.1.5.5.7.3.2" : "1.3.6.1.5.5.7.3.1") ], false));
            request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Root, true, false));

            var serial  = RandomNumberGenerator.GetBytes(16);
            serial[0]  &= 0x7F;
            serial[0]  |= 0x01;

            var now     = DateTimeOffset.UtcNow;
            var leaf    = request.Create(Root, now.AddMinutes(-5), now.AddDays(Profile.ValidDays), serial);

            if (DiskFull)
            {
                Error    = "The disk is full.";
                NotSaved = true;
                return false;
            }

            var one = new Issued(leaf, SignedFor, serial);
            issued[IdOf(leaf)] = one;

            Certificate = Of(one);
            return true;

        }

        public ACMEIssuedCertificate? Get(String Id)
            => issued.TryGetValue(Id, out var one) ? Of(one) : null;

        public ACMEIssuedCertificate? BySerialNumber(Byte[] SerialNumber,
                                                     Byte[] AuthorityKeyIdentifier)
        {

            var rootKeyId = Convert.FromHexString(Root.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Single().SubjectKeyIdentifier!);

            if (!AuthorityKeyIdentifier.AsSpan().SequenceEqual(rootKeyId))
                return null;

            var wanted = SerialNumber.SkipWhile(b => b == 0).ToArray();

            return issued.Values.FirstOrDefault(one => one.SerialNumber.SkipWhile(b => b == 0).SequenceEqual(wanted)) is Issued found
                       ? Of(found)
                       : null;

        }

        public String? ChainPEM(String Id)
            => issued.TryGetValue(Id, out var one)
                   ? one.Certificate.ExportCertificatePem() + "\n" + Root.ExportCertificatePem() + "\n"
                   : null;

        public IReadOnlyList<String> AlternateChainsPEM(String Id)
            => [];

        public Boolean TryRevoke(String                                           Id,
                                 Int32                                            Reason,
                                 String                                           RevokedBy,
                                 [NotNullWhen(true)]  out ACMEIssuedCertificate?  Revoked,
                                 [NotNullWhen(false)] out String?                 Error,
                                 out String?                                      Warning,
                                 out Boolean                                      NotSaved)
        {

            Revoked  = null;
            Error    = null;
            Warning  = null;
            NotSaved = false;

            if (!issued.TryGetValue(Id, out var one))
            {
                Error = $"There is no certificate '{Id}'.";
                return false;
            }

            if (DiskFull)
            {
                Error    = "The disk is full.";
                NotSaved = true;
                return false;
            }

            one.RevokedAt = DateTimeOffset.UtcNow;
            one.Reason    = Reason;

            Revoked = Of(one);
            return true;

        }

        #endregion

        /// <summary>The reason a certificate was revoked for, or null where it was not.</summary>
        public Int32? ReasonOf(String Id)
            => issued.TryGetValue(Id, out var one) ? one.Reason : null;

        /// <summary>Who a certificate was signed for.</summary>
        public String? SignedForOf(String Id)
            => issued.TryGetValue(Id, out var one) ? one.SignedFor : null;

        public static String IdOf(X509Certificate2 Certificate)
            => Certificate.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant();

        private static ACMEIssuedCertificate Of(Issued One)

            => new (IdOf(One.Certificate),
                    One.Certificate.GetNameInfo(X509NameType.SimpleName, false),
                    [ .. One.Certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().SelectMany(san => san.EnumerateDnsNames().
                                                                                                              Concat(san.EnumerateIPAddresses().Select(address => address.ToString()))) ],
                    One.Certificate.NotBefore.ToUniversalTime(),
                    One.Certificate.NotAfter. ToUniversalTime(),
                    false,
                    One.RevokedAt,
                    "server certificate");

        public void Dispose()
        {
            rootKey.Dispose();
            Root.Dispose();
            foreach (var one in issued.Values)
                one.Certificate.Dispose();
        }

    }

}
