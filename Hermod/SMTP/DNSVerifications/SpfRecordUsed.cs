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

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// One SPF record evaluated to come to an SPF result: the domain it was retrieved from and
    /// what it says - what an SPF-DNS field of a failure report names (RFC 6591 §3.2.6: "the DNS
    /// domain from which the record was retrieved, and the content of that record").
    /// </summary>
    /// <param name="Domain">The domain the record was retrieved from, in A-labels.</param>
    /// <param name="Record">The record.</param>
    public sealed record SpfRecordUsed(String  Domain,
                                       String  Record);

}
