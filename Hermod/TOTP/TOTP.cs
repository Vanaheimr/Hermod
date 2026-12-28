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

using System.Globalization;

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


        #region ProcessURLTemplate (URLTemplate, TOTP, Version = null, ChargingStationId = null, EVSEId = null, ...)

        /// <summary>
        /// Expand OCPP / Hermod URL template placeholders case-insensitively.
        /// </summary>
        public static String ProcessURLTemplate(URL          URLTemplate,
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

            => CoreTOTPGenerator.ProcessURLTemplate(
                   URLTemplate.ToString(),
                   TOTP,
                   Version,
                   ChargingStationId,
                   EVSEId,
                   ConnectorId,
                   EVRoamingEVSEId,
                   MaxPower?. kW.          ToString(CultureInfo.InvariantCulture),
                   MaxEnergy?.kWh.         ToString(CultureInfo.InvariantCulture),
                   MaxTime?.  TotalMinutes.ToString(CultureInfo.InvariantCulture),
                   MaxSoC?.   Value.       ToString(CultureInfo.InvariantCulture),
                   MaxCost,
                   TariffId,
                   ChargingProfile,
                   EndTime,
                   UILanguage,
                   Currency,
                   Signature
               );

        #endregion

        #region GenerateURL  (           URLTemplate, SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null, Timestamp = null, TLSExporterMaterial = null, HashAlgorithm = null, ...)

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
                        TOTPHashAlgorithm?  HashAlgorithm         = null,
                        String?             Version               = null,
                        String?             ChargingStationId     = null,
                        String?             EVSEId                = null,
                        String?             ConnectorId           = null,
                        String?             EVRoamingEVSEId       = null,
                        Watt?               MaxPower              = null,
                        WattHour?           MaxEnergy             = null,
                        TimeSpan?           MaxTime               = null,
                        Percentage?         MaxSoC                = null,
                        String?             MaxCost               = null,
                        String?             TariffId              = null,
                        String?             ChargingProfile       = null,
                        String?             EndTime               = null,
                        String?             UILanguage            = null,
                        String?             Currency              = null,
                        String?             Signature             = null)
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
                ProcessURLTemplate(
                    URLTemplate,
                    currentTOTP,
                    Version,
                    ChargingStationId,
                    EVSEId,
                    ConnectorId,
                    EVRoamingEVSEId,
                    MaxPower,
                    MaxEnergy,
                    MaxTime,
                    MaxSoC,
                    MaxCost,
                    TariffId,
                    ChargingProfile,
                    EndTime,
                    UILanguage,
                    Currency,
                    Signature
                ),
                remainingTime,
                endTime
            );

        }

        #endregion

        #region GenerateURLs (           URLTemplate, SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null, Timestamp = null, TLSExporterMaterial = null, HashAlgorithm = null, ...)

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
                         TOTPHashAlgorithm?  HashAlgorithm         = null,
                         String?             Version               = null,
                         String?             ChargingStationId     = null,
                         String?             EVSEId                = null,
                         String?             ConnectorId           = null,
                         String?             EVRoamingEVSEId       = null,
                         Watt?               MaxPower              = null,
                         WattHour?           MaxEnergy             = null,
                         TimeSpan?           MaxTime               = null,
                         Percentage?         MaxSoC                = null,
                         String?             MaxCost               = null,
                         String?             TariffId              = null,
                         String?             ChargingProfile       = null,
                         String?             EndTime               = null,
                         String?             UILanguage            = null,
                         String?             Currency              = null,
                         String?             Signature             = null)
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
                ProcessURLTemplate(URLTemplate, previousTOTP, Version, ChargingStationId, EVSEId, ConnectorId, EVRoamingEVSEId, MaxPower, MaxEnergy, MaxTime, MaxSoC, MaxCost, TariffId, ChargingProfile, EndTime, UILanguage, Currency, Signature),
                ProcessURLTemplate(URLTemplate, currentTOTP,  Version, ChargingStationId, EVSEId, ConnectorId, EVRoamingEVSEId, MaxPower, MaxEnergy, MaxTime, MaxSoC, MaxCost, TariffId, ChargingProfile, EndTime, UILanguage, Currency, Signature),
                ProcessURLTemplate(URLTemplate, nextTOTP,     Version, ChargingStationId, EVSEId, ConnectorId, EVRoamingEVSEId, MaxPower, MaxEnergy, MaxTime, MaxSoC, MaxCost, TariffId, ChargingProfile, EndTime, UILanguage, Currency, Signature),
                remainingTime,
                endTime
            );

        }

        #endregion

        #region GenerateURL  (Timestamp, URLTemplate, SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null,                   TLSExporterMaterial = null, HashAlgorithm = null, ...)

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
                        TOTPHashAlgorithm?  HashAlgorithm         = null,
                        String?             Version               = null,
                        String?             ChargingStationId     = null,
                        String?             EVSEId                = null,
                        String?             ConnectorId           = null,
                        String?             EVRoamingEVSEId       = null,
                        Watt?               MaxPower              = null,
                        WattHour?           MaxEnergy             = null,
                        TimeSpan?           MaxTime               = null,
                        Percentage?         MaxSoC                = null,
                        String?             MaxCost               = null,
                        String?             TariffId              = null,
                        String?             ChargingProfile       = null,
                        String?             EndTime               = null,
                        String?             UILanguage            = null,
                        String?             Currency              = null,
                        String?             Signature             = null)

                => GenerateURL(
                       URLTemplate,
                       SharedSecret,
                       ValidityTime,
                       TOTPLength,
                       Alphabet,
                       Timestamp,
                       TLSExporterMaterial,
                       HashAlgorithm,
                       Version,
                       ChargingStationId,
                       EVSEId,
                       ConnectorId,
                       EVRoamingEVSEId,
                       MaxPower,
                       MaxEnergy,
                       MaxTime,
                       MaxSoC,
                       MaxCost,
                       TariffId,
                       ChargingProfile,
                       EndTime,
                       UILanguage,
                       Currency,
                       Signature
                   );

        #endregion

        #region GenerateURLs (Timestamp, URLTemplate, SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null,                   TLSExporterMaterial = null, HashAlgorithm = null, ...)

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
                         TOTPHashAlgorithm?  HashAlgorithm         = null,
                         String?             Version               = null,
                         String?             ChargingStationId     = null,
                         String?             EVSEId                = null,
                         String?             ConnectorId           = null,
                         String?             EVRoamingEVSEId       = null,
                         Watt?               MaxPower              = null,
                         WattHour?           MaxEnergy             = null,
                         TimeSpan?           MaxTime               = null,
                         Percentage?         MaxSoC                = null,
                         String?             MaxCost               = null,
                         String?             TariffId              = null,
                         String?             ChargingProfile       = null,
                         String?             EndTime               = null,
                         String?             UILanguage            = null,
                         String?             Currency              = null,
                         String?             Signature             = null)

                => GenerateURLs(
                       URLTemplate,
                       SharedSecret,
                       ValidityTime,
                       TOTPLength,
                       Alphabet,
                       Timestamp,
                       TLSExporterMaterial,
                       HashAlgorithm,
                       Version,
                       ChargingStationId,
                       EVSEId,
                       ConnectorId,
                       EVRoamingEVSEId,
                       MaxPower,
                       MaxEnergy,
                       MaxTime,
                       MaxSoC,
                       MaxCost,
                       TariffId,
                       ChargingProfile,
                       EndTime,
                       UILanguage,
                       Currency,
                       Signature
                   );

        #endregion

    }

}
