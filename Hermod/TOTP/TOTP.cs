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

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.MetrologicalCBOR;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.TOTP;

using CoreTOTPGenerator = org.GraphDefined.Vanaheimr.TOTP.TOTPGenerator;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod
{

    /// <summary>
    /// Hermod/Styx adapter around <see cref="CoreTOTPGenerator"/> from
    /// <see href="https://github.com/Vanaheimr/TOTP.NET">Vanaheimr TOTP.NET</see>:
    /// defaults timestamps to Styx's time-travelling <see cref="Timestamp.Now"/> and
    /// provides OCPP/Hermod URL template expansion (<see cref="GenerateURL"/> /
    /// <see cref="GenerateURLs"/>).
    /// </summary>
    public static class TOTPGenerator
    {

        /// <summary>
        /// The default TLS exporter label for TOTP generation with TLS v1.3 channel binding.
        /// </summary>
        public const String TLSExporterLabel  = CoreTOTPGenerator.TLSExporterLabel;

        /// <summary>
        /// How many bytes of TLS exporter material a token is bound with.
        /// </summary>
        public const Int32  TLSExporterLength = CoreTOTPGenerator.TLSExporterLength;

        internal static String TrimWhitespace(String Text)
            => CoreTOTPGenerator.TrimWhitespace(Text);

        internal static Boolean ContainsAmbiguousWhitespace(String Text)
            => CoreTOTPGenerator.ContainsAmbiguousWhitespace(Text);


        #region GenerateTOTP  (           SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null, TOTPTimestamp = null, TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate the current TOTP and the remaining time until the TOTP will change.
        /// Uses <see cref="Timestamp.Now"/> when <paramref name="TOTPTimestamp"/> is omitted.
        /// </summary>
        public static (String          Current,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateTOTP(String              SharedSecret,
                         TimeSpan?           ValidityTime          = null,
                         UInt32?             TOTPLength            = 12,
                         String?             Alphabet              = null,
                         DateTimeOffset?     TOTPTimestamp         = null,
                         Byte[]?             TLSExporterMaterial   = null,
                         TOTPHashAlgorithm?  HashAlgorithm         = null)

                => CoreTOTPGenerator.GenerateTOTP(
                       SharedSecret,
                       ValidityTime,
                       TOTPLength,
                       Alphabet,
                       TOTPTimestamp ?? Timestamp.Now,
                       TLSExporterMaterial,
                       HashAlgorithm
                   );

        #endregion

        #region GenerateTOTP  (Timestamp, SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null,                       TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate the current TOTP and the remaining time until the TOTP will change.
        /// </summary>
        public static (String          Current,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateTOTP(DateTimeOffset      Timestamp,
                         String              SharedSecret,
                         TimeSpan?           ValidityTime          = null,
                         UInt32?             TOTPLength            = 12,
                         String?             Alphabet              = null,
                         Byte[]?             TLSExporterMaterial   = null,
                         TOTPHashAlgorithm?  HashAlgorithm         = null)

                => CoreTOTPGenerator.GenerateTOTP(
                       Timestamp,
                       SharedSecret,
                       ValidityTime,
                       TOTPLength,
                       Alphabet,
                       TLSExporterMaterial,
                       HashAlgorithm
                   );

        #endregion

        #region GenerateTOTPs (           SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null, TOTPTimestamp = null, TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate previous, current and next TOTPs and the remaining time until the current TOTP will change.
        /// Uses <see cref="Timestamp.Now"/> when <paramref name="TOTPTimestamp"/> is omitted.
        /// </summary>
        public static (String          Previous,
                       String          Current,
                       String          Next,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateTOTPs(String              SharedSecret,
                          TimeSpan?           ValidityTime          = null,
                          UInt32?             TOTPLength            = 12,
                          String?             Alphabet              = null,
                          DateTimeOffset?     TOTPTimestamp         = null,
                          Byte[]?             TLSExporterMaterial   = null,
                          TOTPHashAlgorithm?  HashAlgorithm         = null)

                => CoreTOTPGenerator.GenerateTOTPs(
                       SharedSecret,
                       ValidityTime,
                       TOTPLength,
                       Alphabet,
                       TOTPTimestamp ?? Timestamp.Now,
                       TLSExporterMaterial,
                       HashAlgorithm
                   );

        #endregion

        #region GenerateTOTPs (Timestamp, SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null,                       TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate previous, current and next TOTPs and the remaining time until the current TOTP will change.
        /// </summary>
        public static (String          Previous,
                       String          Current,
                       String          Next,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateTOTPs(DateTimeOffset      Timestamp,
                          String              SharedSecret,
                          TimeSpan?           ValidityTime          = null,
                          UInt32?             TOTPLength            = 12,
                          String?             Alphabet              = null,
                          Byte[]?             TLSExporterMaterial   = null,
                          TOTPHashAlgorithm?  HashAlgorithm         = null)

                => CoreTOTPGenerator.GenerateTOTPs(
                       Timestamp,
                       SharedSecret,
                       ValidityTime,
                       TOTPLength,
                       Alphabet,
                       TLSExporterMaterial,
                       HashAlgorithm
                   );

        #endregion


        #region (private) ProcessURLTemplate (URLTemplate, TOTP, Version = null, ChargingStationId = null, EVSEId = null, ...)

        private static String ProcessURLTemplate(URL          URLTemplate,
                                                 String       TOTP,
                                                 String?      Version             = null,
                                                 String?      ChargingStationId   = null,
                                                 String?      EVSEId              = null,
                                                 String?      ConnectorId         = null,
                                                 String?      EVRoamingEVSEId     = null,
                                                 Watt?        MaxPower            = null,
                                                 WattHour?    MaxEnergy           = null,
                                                 TimeSpan?    MaxTime             = null,
                                                 Percentage?  MaxSoC              = null,
                                                 String?      MaxCost             = null,
                                                 String?      TariffId            = null,
                                                 String?      ChargingProfile     = null,
                                                 String?      EndTime             = null,
                                                 String?      UILanguage          = null,
                                                 String?      Currency            = null,
                                                 String?      Signature           = null)

            => URLTemplate.ToString().
                           Replace("{TOTP}",               TOTP,                                  StringComparison.OrdinalIgnoreCase).
                           Replace("{version}",            Version                            ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{chargingstationid}",  ChargingStationId                  ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{evseId}",             EVSEId                             ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{evse}",               EVSEId                             ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{connectorId}",        ConnectorId                        ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{evRoamingEVSEId}",    EVRoamingEVSEId                    ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{roamingevseid}",      EVRoamingEVSEId                    ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{maxPower}",           MaxPower?. kW.          ToString() ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{maxEnergy}",          MaxEnergy?.kWh.         ToString() ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{maxTime}",            MaxTime?.  TotalMinutes.ToString() ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{maxSoC}",             MaxSoC?.   Value.       ToString() ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{maxCost}",            MaxCost                            ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{tariffId}",           TariffId                           ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{chargingProfile}",    ChargingProfile                    ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{endTime}",            EndTime                            ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{uiLanguage}",         UILanguage                         ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{currency}",           Currency                           ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{signature}",          Signature                          ?? "", StringComparison.OrdinalIgnoreCase);

        #endregion

        #region GenerateURL  (           URLTemplate, SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null, Timestamp = null, TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate the current TOTP URL and the remaining time until the URL will change.
        /// </summary>
        public static (String          Current,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateURL(URL                 URLTemplate,
                        String              SharedSecret,
                        TimeSpan?           ValidityTime          = null,
                        UInt32?             TOTPLength            = 12,
                        String?             Alphabet              = null,
                        DateTimeOffset?     Timestamp             = null,
                        Byte[]?             TLSExporterMaterial   = null,
                        TOTPHashAlgorithm?  HashAlgorithm         = null)
        {

            var (currentTOTP, remainingTime, endTime) = GenerateTOTP(
                                                            SharedSecret,
                                                            ValidityTime,
                                                            TOTPLength,
                                                            Alphabet,
                                                            Timestamp,
                                                            TLSExporterMaterial,
                                                            HashAlgorithm
                                                        );

            return (
                ProcessURLTemplate(URLTemplate, currentTOTP),
                remainingTime,
                endTime
            );

        }

        #endregion

        #region GenerateURLs (           URLTemplate, SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null, Timestamp = null, TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate the TOTP URLs and the remaining time until the URLs will change.
        /// </summary>
        public static (String          Previous,
                       String          Current,
                       String          Next,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateURLs(URL                 URLTemplate,
                         String              SharedSecret,
                         TimeSpan?           ValidityTime          = null,
                         UInt32?             TOTPLength            = 12,
                         String?             Alphabet              = null,
                         DateTimeOffset?     Timestamp             = null,
                         Byte[]?             TLSExporterMaterial   = null,
                         TOTPHashAlgorithm?  HashAlgorithm         = null)
        {

            var (previousTOTP, currentTOTP, nextTOTP, remainingTime, endTime) = GenerateTOTPs(
                                                                                    SharedSecret,
                                                                                    ValidityTime,
                                                                                    TOTPLength,
                                                                                    Alphabet,
                                                                                    Timestamp,
                                                                                    TLSExporterMaterial,
                                                                                    HashAlgorithm
                                                                                );

            return (
                ProcessURLTemplate(URLTemplate, previousTOTP),
                ProcessURLTemplate(URLTemplate, currentTOTP),
                ProcessURLTemplate(URLTemplate, nextTOTP),
                remainingTime,
                endTime
            );

        }

        #endregion

        #region GenerateURL  (Timestamp, URLTemplate, SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null,                   TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate the current TOTP URL and the remaining time until the URL will change.
        /// </summary>
        public static (String          Current,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateURL(DateTimeOffset      Timestamp,
                        URL                 URLTemplate,
                        String              SharedSecret,
                        TimeSpan?           ValidityTime          = null,
                        UInt32?             TOTPLength            = 12,
                        String?             Alphabet              = null,
                        Byte[]?             TLSExporterMaterial   = null,
                        TOTPHashAlgorithm?  HashAlgorithm         = null)

                => GenerateURL(
                       URLTemplate,
                       SharedSecret,
                       ValidityTime,
                       TOTPLength,
                       Alphabet,
                       Timestamp,
                       TLSExporterMaterial,
                       HashAlgorithm
                   );

        #endregion

        #region GenerateURLs (Timestamp, URLTemplate, SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null,                   TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate the TOTP URLs and the remaining time until the URLs will change.
        /// </summary>
        public static (String          Previous,
                       String          Current,
                       String          Next,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateURLs(DateTimeOffset      Timestamp,
                         URL                 URLTemplate,
                         String              SharedSecret,
                         TimeSpan?           ValidityTime          = null,
                         UInt32?             TOTPLength            = 12,
                         String?             Alphabet              = null,
                         Byte[]?             TLSExporterMaterial   = null,
                         TOTPHashAlgorithm?  HashAlgorithm         = null)

                => GenerateURLs(
                       URLTemplate,
                       SharedSecret,
                       ValidityTime,
                       TOTPLength,
                       Alphabet,
                       Timestamp,
                       TLSExporterMaterial,
                       HashAlgorithm
                   );

        #endregion

    }

}
