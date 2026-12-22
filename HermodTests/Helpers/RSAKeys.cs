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

using NUnit.Framework;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests
{

    /// <summary>
    /// RSA keys of sizes nobody should use, where the platform makes them.
    /// </summary>
    public static class RSAKeys
    {

        /// <summary>
        /// A new RSA key of the given size. The test is ignored where the
        /// platform makes none of it: macOS has no RSA keys under 1024 bits.
        /// </summary>
        /// <param name="Bits">The size of the key.</param>
        public static RSA CreateOrIgnore(Int32 Bits)
        {

            using (var any = RSA.Create())
                if (!any.LegalKeySizes.Any(sizes => sizes.MinSize <= Bits && Bits <= sizes.MaxSize))
                    Assert.Ignore($"This platform makes no RSA keys of {Bits} bits.");

            return RSA.Create(Bits);

        }

    }

}
