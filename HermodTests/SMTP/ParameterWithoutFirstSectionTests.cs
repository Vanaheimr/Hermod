/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Hermod <https://www.github.com/Vanaheimr/Hermod>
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

using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// RFC 2231 §3: "The count starts at 0 and increments by 1 for each subsequent section of the parameter
    /// value. Decimal values are used and neither leading zeroes nor gaps in the sequence are allowed" - sections
    /// without a section 0 are no parameter value.
    /// </summary>
    [TestFixture]
    public sealed class ParameterWithoutFirstSectionTests
    {

        #region E-89: sections without the first one

        [TestCase("attachment; filename=report.pdf; filename*2*=iso-8859-1''x; filename*3=y",  TestName = "Sections without section 0 do not take the file name away: behind it")]
        [TestCase("attachment; filename*1=x; filename=report.pdf",                              TestName = "Sections without section 0 do not take the file name away: before it")]
        [Description("RFC 2231 §3: \"The count starts at 0 and increments by 1 for each subsequent section of the parameter value\", \"neither leading zeroes nor gaps in the sequence are allowed\"; RFC 2183 §2.8: \"Unrecognized parameters should be ignored\" - filename*2 without a filename*0 is no section of a file name, and the filename= beside it is one")]
        public void Sections_without_the_first_do_not_take_the_file_name_away(String Value)
        {

            Assert.That(MimeContentDisposition.Parse(Value)?.FileName, Is.EqualTo("report.pdf"));

        }


        [TestCase("attachment; filename=old.pdf; filename*0=report; filename*1=.pdf",  "report.pdf",  TestName = "Sections from 0 on are the file name")]
        [TestCase("attachment; filename*0=report.pdf; filename*2=x",                    "report.pdf",  TestName = "The sections before a gap are the file name")]
        [TestCase("attachment; filename=report.pdf",                                    "report.pdf",  TestName = "A file name without sections")]
        [Description("RFC 2231 §3: sections from 0 on are joined, up to a gap")]
        public void Sections_from_the_first_on_are_the_file_name(String Value, String Expected)
        {

            Assert.That(MimeContentDisposition.Parse(Value)?.FileName, Is.EqualTo(Expected));

        }

        #endregion

    }

}
