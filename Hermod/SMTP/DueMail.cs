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

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// A message that is due, as <see cref="IMailQueue.GetDueAsync"/> names it: what has to be known
    /// of it before it is taken from the queue.
    /// </summary>
    /// <param name="Id">The id of the message.</param>
    /// <param name="TargetDomain">The domain it goes to.</param>
    /// <param name="Mail">The message, where the queue has it at hand; null when it is to be read.</param>
    public sealed record DueMail(String       Id,
                                 String       TargetDomain,
                                 QueuedMail?  Mail   = null);

}
