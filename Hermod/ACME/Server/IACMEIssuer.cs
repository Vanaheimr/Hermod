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

using System.Diagnostics.CodeAnalysis;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.ACME.Server
{

    /// <summary>
    /// A certificate an issuer signed, as the ACME server needs to know it:
    /// to deliver it, to revoke it, and to say when it is renewed.
    /// </summary>
    /// <param name="Id">Its SHA-256 fingerprint, lower-case hex.</param>
    /// <param name="CommonName">The common name of its subject.</param>
    /// <param name="Names">Its alternative names, as text: host names and addresses.</param>
    /// <param name="NotBefore">Since when it holds.</param>
    /// <param name="NotAfter">Until when it holds.</param>
    /// <param name="IsCA">Whether it is a CA's - which is not revoked over ACME.</param>
    /// <param name="RevokedAt">When it was revoked, or null.</param>
    /// <param name="InWords">What it is, for a log line: "server certificate".</param>
    public sealed record ACMEIssuedCertificate(String                 Id,
                                               String                 CommonName,
                                               IReadOnlyList<String>  Names,
                                               DateTimeOffset         NotBefore,
                                               DateTimeOffset         NotAfter,
                                               Boolean                IsCA,
                                               DateTimeOffset?        RevokedAt,
                                               String                 InWords);


    /// <summary>
    /// What signs for an ACME server (<see cref="ACMEServer"/>): a CA, and
    /// whatever keeps what it signed. The server proves the names; the issuer
    /// signs them, delivers the chain, revokes, and finds a certificate again.
    /// A PKI is one; a bench's CA of a test another.
    /// </summary>
    /// <remarks>
    /// A certificate is named by its SHA-256 fingerprint, lower-case hex, all
    /// through. Every method is called under the server's lock of its state:
    /// it does not call the server back.
    /// </remarks>
    public interface IACMEIssuer
    {

        /// <summary>
        /// A profile of the settings in the issuer's own words - its issuer
        /// one it knows, its profile one it signs, its days as many as it
        /// signs for - or why not.
        /// </summary>
        /// <param name="Profile">The profile, as the settings say it.</param>
        /// <param name="Where">Where in the settings it is, for the error: "the profile 'shortlived'".</param>
        /// <param name="Checked">The profile, normalized.</param>
        /// <param name="Error">Why it is none the issuer signs.</param>
        Boolean TryCheck(ACMEServerProfile                            Profile,
                         String                                       Where,
                         [NotNullWhen(true)]  out ACMEServerProfile?  Checked,
                         [NotNullWhen(false)] out String?             Error);

        /// <summary>
        /// Why the issuer of a profile signs nothing now - its CA expired, its
        /// key not at hand - or null where it signs.
        /// </summary>
        String? WhyNot(ACMEServerProfile Profile);

        /// <summary>
        /// What a profile signs, in words: "server certificate".
        /// </summary>
        String InWords(ACMEServerProfile Profile);

        /// <summary>
        /// What signs a profile, in words, for a log line: the common name of
        /// a CA.
        /// </summary>
        String NameOf(ACMEServerProfile Profile);

        /// <summary>
        /// A certificate signed for the CSR, for exactly the given names, as
        /// the profile says - or why not: a CSR it does not sign (badCSR), or
        /// one it signed and could not keep (NotSaved: serverInternal).
        /// </summary>
        /// <param name="Profile">What the order is signed as.</param>
        /// <param name="CSR">The CSR, DER: its key is taken, nothing else.</param>
        /// <param name="CommonName">The common name of the subject.</param>
        /// <param name="Names">The names of the order, as its identifiers say them.</param>
        /// <param name="SignedFor">Who it is signed for, for the issuer's records: "ACME account 7f3a...".</param>
        /// <param name="Certificate">What was signed.</param>
        /// <param name="Error">Why nothing was.</param>
        /// <param name="NotSaved">Whether it was the issuer's own fault - a disk that failed - rather than the CSR's.</param>
        Boolean TryIssue(ACMEServerProfile                                Profile,
                         Byte[]                                           CSR,
                         String                                           CommonName,
                         IReadOnlyList<String>                            Names,
                         String                                           SignedFor,
                         [NotNullWhen(true)]  out ACMEIssuedCertificate?  Certificate,
                         [NotNullWhen(false)] out String?                 Error,
                         out Boolean                                      NotSaved);

        /// <summary>
        /// A certificate the issuer signed, by its fingerprint, or null where
        /// it is none of its.
        /// </summary>
        ACMEIssuedCertificate? Get(String Id);

        /// <summary>
        /// A certificate the issuer signed, not a CA's, by its serial number and
        /// the key identifier of the CA that signed it - what an identifier of
        /// renewal information names (RFC 9773, section 4.1) - or null.
        /// </summary>
        ACMEIssuedCertificate? BySerialNumber(Byte[] SerialNumber,
                                              Byte[] AuthorityKeyIdentifier);

        /// <summary>
        /// The chain of a certificate the issuer signed, PEM, the certificate
        /// first - or null where it is none of its.
        /// </summary>
        String? ChainPEM(String Id);

        /// <summary>
        /// The other chains of the certificate, to other roots (RFC 8555,
        /// section 7.4.2) - none where there is one root only.
        /// </summary>
        IReadOnlyList<String> AlternateChainsPEM(String Id);

        /// <summary>
        /// A certificate revoked for one of the reasons of RFC 5280 - or why not.
        /// </summary>
        /// <param name="Id">Its fingerprint.</param>
        /// <param name="Reason">The reason of RFC 5280, one ACME allows.</param>
        /// <param name="RevokedBy">Who revoked it, for the issuer's records.</param>
        /// <param name="Revoked">The certificate, revoked.</param>
        /// <param name="Error">Why it was not.</param>
        /// <param name="Warning">What went wrong beside it, where it was revoked all the same: a CRL not written anew.</param>
        /// <param name="NotSaved">Whether it was the issuer's own fault.</param>
        Boolean TryRevoke(String                                           Id,
                          Int32                                            Reason,
                          String                                           RevokedBy,
                          [NotNullWhen(true)]  out ACMEIssuedCertificate?  Revoked,
                          [NotNullWhen(false)] out String?                 Error,
                          out String?                                      Warning,
                          out Boolean                                      NotSaved);

    }

}
