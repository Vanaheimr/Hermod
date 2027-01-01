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

using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Text;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Mail
{

    public static class Tools
    {

        #region TryParseMail(MailText, out MailHeaders, out MailBody)

        public static Boolean TryParseMail(String                                    MailText,
                                           out ConcurrentDictionary<String, String>  MailHeaders,
                                           out List<String>                          MailBody)

            => Tools.TryParseMail(
                   MailText.Split([ "\r\n", "\r", "\n" ], StringSplitOptions.None),
                   out MailHeaders,
                   out MailBody
               );

        #endregion

        #region TryParseMail(MailText, out MailHeaders, out MailBody)

        public static Boolean TryParseMail(IEnumerable<String>                       MailText,
                                           out ConcurrentDictionary<String, String>  MailHeaders,
                                           out List<String>                          MailBody)
        {

            try
            {

                MailHeaders     = new ConcurrentDictionary<String, String>(StringComparer.OrdinalIgnoreCase);
                var MailHeader  = MailText.TakeWhile(line => line.IsNeitherNullNorEmpty()).ToList();

                var Key         = "";
                // A field may be folded onto any number of lines (RFC 5322 §2.2.3): appended to a
                // builder, each line is copied once - "Value += ..." copied the whole field again
                // for every line, a time that grows with the square of their number.
                var Value       = new StringBuilder();
                var space       = ' ';
                var tab         = '\t';
                var splitter    = new Char[1] { ':' };
                String[] Splitted;

                foreach (var mailHeaderLine in MailHeader)
                {

                    if (mailHeaderLine.StartsWith(space) ||
                        mailHeaderLine.StartsWith(tab))
                    {
                        if (Key != "")
                            Value.Append(' ').Append(mailHeaderLine.Trim());
                    }

                    else
                    {

                        if (Key != "")
                        {
                            MailHeaders.TryAdd(Key, Value.ToString());
                            Key   = "";
                            Value.Clear();
                        }

                        Splitted = mailHeaderLine.Split(splitter, 2);

                        // A line that is no field - the "From " line of a mailbox file, a field a
                        // gateway broke in two - is passed over, and the lines that continue it: the
                        // fields beside it are what they are, and so is the body.
                        if (Splitted.Length < 2)
                            continue;

                        Key      = Splitted[0].Trim();
                        Value.Append(Splitted[1].Trim());

                    }

                }

                if (Key != "")
                    MailHeaders.TryAdd(Key, Value.ToString());

                MailBody = [.. MailText.SkipWhile(line => line.IsNeitherNullNorEmpty()).Skip(1)];

            }
            catch
            {
                MailHeaders = [];
                MailBody    = [];
                return false;
            }

            return true;

        }

        #endregion


        public static T SetEMailHeader<T>(this T EMail, String Key, String Value)
            where T : AbstractEMail
        {

            EMail.RemoveEMailHeader(Key);
            EMail.AddEMailHeader(Key, Value);

            return EMail;

        }

    }

}
