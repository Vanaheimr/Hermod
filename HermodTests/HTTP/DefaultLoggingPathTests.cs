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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP
{

    /// <summary>
    /// Where an HTTP API that was given no logging path logs: next to the program,
    /// or below the directories systemd gave the service, as the program's own
    /// directory is read-only there.
    /// </summary>
    [TestFixture]
    public class DefaultLoggingPathTests
    {

        private sealed class TestAPI(Boolean DisableLogging,
                                     String? LoggingPath)

            : AHTTPAPIBase(I18NString.Create("Test API"),
                           DisableLogging: DisableLogging,
                           LoggingPath:    LoggingPath);


        private static Func<String, String?> Environment(params (String Name, String Value)[] Variables)
        {
            var variables = Variables.ToDictionary(variable => variable.Name, variable => variable.Value);
            return name => variables.TryGetValue(name, out var value) ? value : null;
        }


        [Test]
        public void WithoutSystemdTheProgramsDirectoryIsUsed()
        {

            var expected = Path.Combine(AppContext.BaseDirectory, AHTTPAPIBase.DefaultHTTPAPI_LoggingPath);

            Assert.That(AHTTPAPIBase.DefaultLoggingPath(Environment()),                                       Is.EqualTo(expected));

            // A state directory alone - set by hand, not by systemd - changes nothing.
            Assert.That(AHTTPAPIBase.DefaultLoggingPath(Environment(("STATE_DIRECTORY", "/var/lib/test"))),  Is.EqualTo(expected));

        }

        [Test]
        public void UnderSystemdTheStateDirectoryIsUsed()
        {

            Assert.That(AHTTPAPIBase.DefaultLoggingPath(Environment(("INVOCATION_ID",   "0123456789abcdef"),
                                                                    ("STATE_DIRECTORY", "/var/lib/test:/var/lib/other"),
                                                                    ("LOGS_DIRECTORY",  "/var/log/test"))),
                        Is.EqualTo(Path.Combine("/var/lib/test", AHTTPAPIBase.DefaultHTTPAPI_LoggingPath)));

            Assert.That(AHTTPAPIBase.DefaultLoggingPath(Environment(("INVOCATION_ID",   "0123456789abcdef"),
                                                                    ("LOGS_DIRECTORY",  "/var/log/test"))),
                        Is.EqualTo(Path.Combine("/var/log/test",  AHTTPAPIBase.DefaultHTTPAPI_LoggingPath)));

            // Under systemd without either directory, the program's directory is all there is.
            Assert.That(AHTTPAPIBase.DefaultLoggingPath(Environment(("INVOCATION_ID",   "0123456789abcdef"))),
                        Is.EqualTo(Path.Combine(AppContext.BaseDirectory, AHTTPAPIBase.DefaultHTTPAPI_LoggingPath)));

        }

        [Test]
        public void AnAPIThatLogsNothingCreatesNoDirectory()
        {

            var directory = Path.Combine(Path.GetTempPath(), "HermodTests-" + Guid.NewGuid().ToString("N"));

            try
            {

                var silent = new TestAPI(DisableLogging: true,  LoggingPath: directory);
                Assert.That(Directory.Exists(directory), Is.False);
                Assert.That(silent.DisableLogging,       Is.True);

                var logging = new TestAPI(DisableLogging: false, LoggingPath: directory);
                Assert.That(Directory.Exists(directory), Is.True);
                Assert.That(logging.DisableLogging,      Is.False);
                Assert.That(logging.LoggingPath,         Is.EqualTo(directory + Path.DirectorySeparatorChar));

            }
            finally
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }

        }

    }

}
