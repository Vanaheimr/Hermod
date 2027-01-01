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

using System;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP
{

    /// <summary>
    /// JSON content representation.
    /// </summary>
    public static class APIKeyRightsExtensions
    {

        public static APIKeyRights Parse(String Text)

            => Text switch {
                "readWrite"    => APIKeyRights.ReadWrite,
                "readWriteNew" => APIKeyRights.ReadWriteNew,
                _              => APIKeyRights.ReadOnly,
            };

        public static String AsText(this APIKeyRights APIKeyRight)

            => APIKeyRight switch {
                APIKeyRights.ReadWrite    => "readWrite",
                APIKeyRights.ReadWriteNew => "readWriteNew",
                _                         => "readOnly",
            };


        /// <summary>
        /// Whether an API key with the given access rights signs a request with the given
        /// HTTP method in: one for reading only for the safe methods, which change nothing
        /// on the server (HTTPMethod.IsSafe), and the others for every method.
        /// </summary>
        /// <param name="APIKeyRight">The access rights of an API key.</param>
        /// <param name="HTTPMethod">The HTTP method of a request.</param>
        public static Boolean Allows(this APIKeyRights  APIKeyRight,
                                     HTTPMethod         HTTPMethod)

            => HTTPMethod.IsSafe ||
               APIKeyRight is APIKeyRights.ReadWrite or APIKeyRights.ReadWriteNew;


        /// <summary>
        /// Whether a request signed in by an API key with the given access rights may add
        /// new API keys.
        /// </summary>
        /// <param name="APIKeyRight">The access rights of an API key.</param>
        public static Boolean AllowsNewAPIKeys(this APIKeyRights APIKeyRight)

            => APIKeyRight == APIKeyRights.ReadWriteNew;

    }

    /// <summary>
    /// Access rights for API keys.
    /// </summary>
    public enum APIKeyRights
    {

        /// <summary>
        /// Read-only access: requests with a safe HTTP method, e.g. GET.
        /// </summary>
        ReadOnly,

        /// <summary>
        /// Read &amp; write access, but not for creating new API keys.
        /// </summary>
        ReadWrite,

        /// <summary>
        /// Read &amp; write access and can create new API keys.
        /// </summary>
        ReadWriteNew

    }

}
