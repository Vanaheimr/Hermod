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

using System.Text;
using System.Text.RegularExpressions;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Mail
{

    /// <summary>
    /// Whom a reply goes to.
    /// </summary>
    public enum ReplyKind
    {

        /// <summary>
        /// Whoever wrote it - Reply-To, or else From.
        /// </summary>
        Sender,

        /// <summary>
        /// Whoever wrote it, and everybody else it went to.
        /// </summary>
        All,

        /// <summary>
        /// The mailing list it came through (List-Post).
        /// </summary>
        List

    }

    /// <summary>
    /// Who a reply goes to.
    /// </summary>
    public sealed record ReplyAddressing(IReadOnlyList<MailboxAddress>  To,
                                         IReadOnlyList<MailboxAddress>  Cc);


    /// <summary>
    /// What an answer or a forward takes from the message it answers: a subject
    /// with one "Re:" or "Fwd:", the thread (In-Reply-To, References - RFC 5322
    /// §3.6.4), whom it goes to, and the text it quotes.
    /// </summary>
    public static partial class MailReplies
    {

        #region Data

        // What mail programs put before a subject, in the languages they are most
        // often set to: Re, Aw (de), Sv (da, no, sv), Antw (nl), Fwd, Fw, Wg (de),
        // Tr (fr), Rv (es), Doorst (nl) - with a count, "Re[2]:", or a list tag.
        [GeneratedRegex(@"\G\s*(?:re|aw|sv|antw|fwd?|wg|tr|rv|doorst)\s*(?:\[\d+\]|\(\d+\))?\s*:\s*", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
        private static partial Regex Prefix();

        // The tag a mailing list puts before the subject: "[dev] ".
        [GeneratedRegex(@"\G\s*\[[^\[\]]*\]\s*", RegexOptions.CultureInvariant)]
        private static partial Regex ListTag();

        /// <summary>
        /// How many message ids References keeps: the first, which names the thread,
        /// and the newest - enough for every mail program to find its place.
        /// </summary>
        public const Int32 MaxReferences = 20;

        #endregion


        #region BaseSubject(Subject) / ReplySubject(Subject) / ForwardSubject(Subject)

        /// <summary>
        /// The subject without what mail programs put before it - "Re: AW: Fwd:" - also where
        /// a mailing list's tag stands among them: "[dev] Re: Hello" is "[dev] Hello", the tag
        /// kept, once, before the subject.
        /// </summary>
        /// <remarks>
        /// RFC 5322 §3.6.5: the subject of a reply is "Re: " and the original's, and "only one
        /// instance of the literal string "Re: " ought to be used" - a list that puts its tag
        /// before "Re: " would have it twice in the answer.
        /// </remarks>
        public static String BaseSubject(String Subject)
        {

            // Each is taken off where the last one ended: the subject is not copied for it, and a
            // tag is looked for among those that were there in one step - whoever wrote the message
            // wrote its subject, of any length.
            var tags  = new List<String>();
            var known = new HashSet<String>(StringComparer.OrdinalIgnoreCase);
            var start = 0;

            while (true)
            {

                if (Prefix().Match(Subject, start) is { Success: true } prefix)
                    start += prefix.Length;

                else if (ListTag().Match(Subject, start) is { Success: true } tag)
                {
                    if (known.Add(tag.Value.Trim()))
                        tags.Add(tag.Value.Trim());
                    start += tag.Length;
                }

                else
                    break;

            }

            return String.Join(" ", [ .. tags, Subject[start..].Trim() ]).Trim();

        }

        /// <summary>
        /// The subject of an answer: one "Re:" before what it was about.
        /// </summary>
        public static String ReplySubject(String Subject)
            => "Re: " + BaseSubject(Subject);

        /// <summary>
        /// The subject of a forward: one "Fwd:" before what it was about.
        /// </summary>
        public static String ForwardSubject(String Subject)
            => "Fwd: " + BaseSubject(Subject);

        #endregion

        #region InReplyTo(Original) / References(Original)

        /// <summary>
        /// The message id an answer names in In-Reply-To - none for a message that has none.
        /// </summary>
        public static IReadOnlyList<String> InReplyTo(MimeMessage Original)
            => Original.MessageId is { } id ? [ id ] : [];

        /// <summary>
        /// The References of an answer: those of the message it answers, and that
        /// message - the first and the newest when they are too many.
        /// </summary>
        /// <remarks>
        /// RFC 5322 §3.6.4: "If the parent message does not contain a
        /// "References:" field but does have an "In-Reply-To:" field containing a
        /// single message identifier, then the "References:" field will contain the
        /// contents of the parent's "In-Reply-To:" field followed by the contents of
        /// the parent's "Message-ID:" field" - mail from programs that write only
        /// In-Reply-To keeps the thread's first message.
        /// </remarks>
        public static IReadOnlyList<String> References(MimeMessage Original)
        {

            var parents = Original.References.Count > 0
                              ? Original.References
                              : Original.InReplyTo.Count == 1
                                    ? Original.InReplyTo
                                    : [];

            var thread = parents.
                             Concat(Original.MessageId is { } id ? [ id ] : []).
                             Distinct().
                             ToList();

            return thread.Count <= MaxReferences
                       ? thread
                       : [ thread[0], .. thread.TakeLast(MaxReferences - 1) ];

        }

        #endregion

        #region ListPost(Original)

        /// <summary>
        /// The address a list takes posts at - the mailto: of List-Post (RFC 2369) -
        /// or null when it takes none ("NO") or names no list.
        /// </summary>
        /// <remarks>
        /// RFC 2369 §2: the field is angle-bracket enclosed URLs, "with internal whitespace
        /// being ignored", alternatives separated by commas, in their order of preference; and
        /// "client applications MUST follow the following guidelines": a field that,
        /// "following any leading whitespace, including comments", begins with no "&lt;" is
        /// ignored; "Any characters following an angle bracket enclosed URL SHOULD be ignored,
        /// unless a comma is the first non-whitespace/comment character after the closing
        /// angle bracket"; and after a sub-item that is no such URL, the remainder is ignored.
        /// The first mailto URL among them names the list (RFC 6068).
        /// </remarks>
        public static String? ListPost(MimeMessage Original)
        {

            foreach (var url in ListUrls(Original.Root.Headers.Get("List-Post") ?? ""))
                if (url.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase))
                    foreach (var address in SMTP.MailtoUri.Addresses(url))
                        if (MimeEncoding.IsAddress(address))
                            return address;

            return null;

        }

        /// <summary>
        /// The URLs of a list header field (RFC 2369 §2), white space inside their angle
        /// brackets taken away, as far as the field's guidelines let them be read.
        /// </summary>
        internal static IEnumerable<String> ListUrls(String Value)
        {

            var i = 0;

            while (true)
            {

                i = SkipCommentsAndWhiteSpace(Value, i);

                if (i >= Value.Length || Value[i] != '<')
                    yield break;

                var end = Value.IndexOf('>', i + 1);
                if (end < 0)
                    yield break;

                yield return String.Concat(Value[(i + 1)..end].Where(character => !Char.IsWhiteSpace(character)));

                i = SkipCommentsAndWhiteSpace(Value, end + 1);

                if (i >= Value.Length || Value[i] != ',')
                    yield break;

                i++;

            }

        }

        // White space and comments (RFC 5322 §3.2.2: nested, with quoted-pairs).
        private static Int32 SkipCommentsAndWhiteSpace(String Value, Int32 Index)
        {

            var depth = 0;

            for (; Index < Value.Length; Index++)
            {

                var character = Value[Index];

                if (depth > 0)
                {
                    if      (character == '\\') Index++;
                    else if (character == '(')  depth++;
                    else if (character == ')')  depth--;
                }
                else if (character == '(')
                    depth++;
                else if (!Char.IsWhiteSpace(character))
                    break;

            }

            return Index;

        }

        #endregion

        #region Addressing(Original, Kind, OwnAddresses)

        /// <summary>
        /// Whom an answer goes to.
        /// </summary>
        /// <remarks>
        /// <para>
        /// To the sender: Reply-To when the message has one, else From - or, for a
        /// message one sent oneself, whom it went to.
        /// </para>
        /// <para>
        /// To all: that, and everybody else in To and Cc, but none of one's own
        /// addresses and nobody twice: those in To stay in To, those in Cc in Cc.
        /// </para>
        /// <para>
        /// To the list: its List-Post address - or, when there is none, the sender.
        /// </para>
        /// <para>
        /// Two addresses are one mailbox when their local-parts are the same and their domains
        /// the same but for case, in U-labels or in A-labels: RFC 5321 §2.4, "the local-part of
        /// a mailbox MUST BE treated as case sensitive" - Smith@ and smith@ both get a reply to all, and a message from
        /// Alice@example.org is not one's own for alice@example.org, but goes to its author
        /// (RFC 5322 §3.6.3).
        /// </para>
        /// </remarks>
        /// <param name="OwnAddresses">The addresses of whoever answers - left out of the recipients.</param>
        public static ReplyAddressing Addressing(MimeMessage          Original,
                                                 ReplyKind            Kind,
                                                 IEnumerable<String>  OwnAddresses)
        {

            var own    = new HashSet<String>(OwnAddresses.Select(Mailbox), StringComparer.Ordinal);
            var mine   = Original.From.Any(from => own.Contains(Mailbox(from.Address)));

            if (Kind == ReplyKind.List && ListPost(Original) is { } list)
                return new ReplyAddressing([ new MailboxAddress(null, list) ], []);

            var sender = mine
                             ? Original.To
                             : Original.ReplyTo.Count > 0 ? Original.ReplyTo : Original.From;

            // One's own addresses are seen already - except, in an answer to one's own
            // message, those it went to: a note to oneself is answered to oneself.
            var seen   = new HashSet<String>(mine ? [] : own, StringComparer.Ordinal);
            var to     = Distinct(sender, seen);

            seen.UnionWith(own);

            if (Kind != ReplyKind.All)
                return new ReplyAddressing(to, []);

            return new ReplyAddressing(
                       [ .. to, .. Distinct(Original.To, seen) ],
                       Distinct(Original.Cc, seen)
                   );

        }

        /// <summary>
        /// The mailboxes whose address is not seen yet - each then seen.
        /// </summary>
        private static List<MailboxAddress> Distinct(IEnumerable<MailboxAddress>  Mailboxes,
                                                     HashSet<String>              Seen)

            => [ .. Mailboxes.Where(mailbox => Seen.Add(Mailbox(mailbox.Address))) ];

        /// <summary>
        /// The mailbox an address names, as a key: the local-part as it is - RFC 5321 §2.4,
        /// "the local-part of a mailbox MUST BE treated as case sensitive" - and the domain,
        /// after the last "@", in A-labels and in lower case: RFC 5890 §2.3.2.4, "If the
        /// A-labels are equal in a case-independent comparison, then the labels are considered
        /// equivalent, no matter how they are represented".
        /// </summary>
        private static String Mailbox(String Address)
            => SMTP.Idna.MailboxKey(Address);

        #endregion

        #region Quote(Text)

        /// <summary>
        /// Text as an answer quotes it: "> " before every line, ">" before a line
        /// that is a quote already (RFC 3676 §4.5), with the white space at the end
        /// of the text taken away.
        /// </summary>
        public static String Quote(String Text)
        {

            var quoted = new StringBuilder();

            foreach (var line in Text.TrimEnd().Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
                quoted.Append(line.StartsWith('>') ? ">" : line.Length == 0 ? ">" : "> ").Append(line.TrimEnd()).Append('\n');

            return quoted.ToString();

        }

        #endregion

    }

}
