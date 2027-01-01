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

using System.Text.RegularExpressions;
using System.Diagnostics.CodeAnalysis;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Mail
{

    /// <summary>
    /// A unique mailing list identification.
    /// </summary>
    public class ListId : IEquatable<ListId>,
                          IComparable<ListId>,
                          IComparable
    {

        #region Public constants

        /// <summary>
        /// A regular expression to validate a List-Id e-mail header field.
        /// Mailinglist &lt;list@example.org&gt;
        /// </summary>
        public static readonly Regex ListIdRegularExpression = new ("^([^<]+)<([^>]+)>$");

        #endregion

        #region Properties

        /// <summary>
        /// The name of the mailing list.
        /// </summary>
        public String  Name              { get; }

        /// <summary>
        /// The unique identification of the mailing list.
        /// </summary>
        public String  Identification    { get; }


        /// <summary>
        /// The string value of a mailing list identification: "Name &lt;id&gt;", or
        /// "&lt;id&gt;" for a list without a name.
        /// </summary>
        public String  Value
            => Name.Length > 0
                   ? $"{Name} <{Identification}>"
                   : $"<{Identification}>";

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a new unique mailing list identification.
        /// </summary>
        /// <param name="Name">The name of the mailing list.</param>
        /// <param name="Identification">The unique identification of the mailing list.</param>
        private ListId(String  Name,
                       String  Identification)
        {

            this.Name           = Name;
            this.Identification = Identification;

        }

        #endregion


        #region (static) Parse    (Text)

        /// <summary>
        /// Parse a mailing list identification from a string.
        /// </summary>
        /// <param name="Text">A string representation of a mailing list identification.</param>
        public static ListId? Parse(String Text)
        {

            if (TryParse(Text, out var listId))
                return listId;

            return null;

        }

        #endregion

        #region (static) TryParse (Text, out ListId)

        /// <summary>
        /// Try to parse a mailing list identification from a string: a List-Id
        /// header value as RFC 2919 §3 writes it - an optional name and the id in
        /// angle brackets, "Hermod developers &lt;hermod-dev.lists.example.org&gt;" -
        /// or, as some lists send it, the bare id.
        /// </summary>
        /// <remarks>
        /// The id is a dot-atom with no "@" in it: it names a list, not a mailbox.
        /// This used to be matched with the e-mail address pattern, which wants an
        /// "@" - so no real List-Id was ever recognised.
        /// The name is a phrase (RFC 2919 §3, RFC 5322 §3.2.5: phrase = 1*word), and
        /// each of its words may be quoted: the quotes of every word go, not only
        /// those around a name that is one quoted string - "Sales" "EU" and
        /// Sales "EU" are Sales EU, as <see cref="MailboxAddress"/> reads the same
        /// phrase. Then the encoded words (RFC 2047) are decoded, so that a quote one
        /// of them stands for stays.
        /// </remarks>
        /// <param name="Text">A string representation of a mailing list identification.</param>
        /// <param name="ListId">The parsed mailing list identification.</param>
        public static Boolean TryParse(String                           Text,
                                       [NotNullWhen(true)] out ListId?  ListId)
        {

            ListId = null;

            if (String.IsNullOrWhiteSpace(Text))
                return false;

            // Not with regular expressions: they try every blank before the bracket, and every dot
            // of the id, as the place where it might go on - the square of the length of a value
            // that is none.
            var text    = Text.Trim();
            var bracket = text.LastIndexOf('<');

            if (bracket >= 0 && text.EndsWith('>') && IsId(text.AsSpan()[(bracket + 1)..^1]))
            {

                var phrase = text[..bracket].TrimEnd();

                if (phrase.Contains('\n'))
                    return false;

                ListId = new ListId(EncodedWords.Decode(MailboxAddress.Unquote(phrase)).Trim(),
                                    text[(bracket + 1)..^1]);
                return true;

            }

            if (!text.Contains('"') && IsId(text))
            {
                ListId = new ListId("", text);
                return true;
            }

            return false;

        }

        /// <summary>
        /// Whether a text has the form of an id: a dot that is neither its first nor its last
        /// character, and no bracket, no "@" and no white space.
        /// </summary>
        private static Boolean IsId(ReadOnlySpan<Char> Id)
        {

            foreach (var character in Id)
                if (character is '<' or '>' or '@' || Char.IsWhiteSpace(character))
                    return false;

            return Id.Length > 2 && Id[1..^1].Contains('.');

        }

        #endregion


        #region Operator overloading

        #region Operator == (ListId1, ListId2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="ListId1">A ListId.</param>
        /// <param name="ListId2">Another ListId.</param>
        /// <returns>true|false</returns>
        public static Boolean operator == (ListId ListId1,
                                           ListId ListId2)
        {

            // If both are null, or both are same instance, return true.
            if (Object.ReferenceEquals(ListId1, ListId2))
                return true;

            // If one is null, but not both, return false.
            if (((Object?) ListId1 is null) || ((Object?) ListId2 is null))
                return false;

            return ListId1.Equals(ListId2);

        }

        #endregion

        #region Operator != (ListId1, ListId2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="ListId1">A ListId.</param>
        /// <param name="ListId2">Another ListId.</param>
        /// <returns>true|false</returns>
        public static Boolean operator != (ListId ListId1, ListId ListId2)
        {
            return !(ListId1 == ListId2);
        }

        #endregion

        #region Operator <  (ListId1, ListId2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="ListId1">A ListId.</param>
        /// <param name="ListId2">Another ListId.</param>
        /// <returns>true|false</returns>
        public static Boolean operator < (ListId ListId1, ListId ListId2)
        {
            return ListId1.CompareTo(ListId2) < 0;
        }

        #endregion

        #region Operator <= (ListId1, ListId2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="ListId1">A ListId.</param>
        /// <param name="ListId2">Another ListId.</param>
        /// <returns>true|false</returns>
        public static Boolean operator <= (ListId ListId1, ListId ListId2)
        {
            return !(ListId1 > ListId2);
        }

        #endregion

        #region Operator >  (ListId1, ListId2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="ListId1">A ListId.</param>
        /// <param name="ListId2">Another ListId.</param>
        /// <returns>true|false</returns>
        public static Boolean operator >(ListId ListId1, ListId ListId2)
        {
            return ListId1.CompareTo(ListId2) > 0;
        }

        #endregion

        #region Operator >= (ListId1, ListId2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="ListId1">A ListId.</param>
        /// <param name="ListId2">Another ListId.</param>
        /// <returns>true|false</returns>
        public static Boolean operator >= (ListId ListId1, ListId ListId2)
        {
            return !(ListId1 < ListId2);
        }

        #endregion

        #endregion

        #region IComparable<ListId> Member

        #region CompareTo(Object)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="Object">A mailing list identification to compare with.</param>
        public Int32 CompareTo(Object? Object)

            => Object is ListId listId
                   ? CompareTo(listId)
                   : throw new ArgumentException("The given object is not a mailing list identification!",
                                                 nameof(Object));

        #endregion

        #region CompareTo(ListId)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="ListId">A mailing list identification to compare with.</param>
        public Int32 CompareTo(ListId? ListId)
        {

            if (ListId is null)
                throw new ArgumentNullException(nameof(ListId), "The given mailing list identification must not be null!");

            // RFC 2919 §6: only the identifier in the angle brackets, in any case - zero exactly
            // when the two are one list (Equals).
            return String.Compare(Identification, ListId.Identification, StringComparison.OrdinalIgnoreCase);

        }

        #endregion

        #endregion

        #region IEquatable<ListId> Members

        #region Equals(Object)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="Object">A mailing list identification to compare with.</param>
        public override Boolean Equals(Object? Object)

            => Object is ListId listId &&
                   Equals(listId);

        #endregion

        #region Equals(ListId)

        /// <summary>
        /// Compares two ListIds for equality.
        /// </summary>
        /// <param name="ListId">A mailing list identification to compare with.</param>
        public Boolean Equals(ListId? ListId)

            => ListId is not null &&

               // RFC 2919 §6: "There is only one operation defined for list identifiers, that of
               // case insensitive equality", and "The comparison operation MUST ignore any part of
               // the List-Id header outside of the angle brackets" - the name is not compared.
               String.Equals(Identification,
                             ListId.Identification,
                             StringComparison.OrdinalIgnoreCase);

        #endregion

        #endregion

        #region (override) GetHashCode()

        /// <summary>
        /// Return the HashCode of this object.
        /// </summary>
        public override Int32 GetHashCode()

            => StringComparer.OrdinalIgnoreCase.GetHashCode(Identification);

        #endregion

        #region (override) ToString()

        /// <summary>
        /// Returns a formatted string representation of this object.
        /// </summary>
        /// <returns>A formatted string representation of this object.</returns>
        public override String ToString()

            => Value;

        #endregion

    }

}
