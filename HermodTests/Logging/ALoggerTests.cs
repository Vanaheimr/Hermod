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

using org.GraphDefined.Vanaheimr.Hermod.Logging;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.Logging
{

    [TestFixture]
    public class ALoggerTests
    {

        private sealed class TestLogger : ALogger
        {
            public List<(String EventName, LogTargets Target)> DebugCalls   { get; } = [];
            public List<(String EventName, LogTargets Target)> UndebugCalls { get; } = [];

            public TestLogger(String                   LoggingPath,
                              String                   Context,
                              LogfileCreatorDelegate?  LogfileCreator = null)
                : base(LoggingPath:    LoggingPath,
                       Context:        Context,
                       LogfileCreator: LogfileCreator)
            { }

            protected override Boolean InternalDebug(String      LogEventName,
                                                     LogTargets  LogTarget)
            {
                DebugCalls.Add((LogEventName, LogTarget));
                return true;
            }

            protected override Boolean InternalUndebug(String      LogEventName,
                                                       LogTargets  LogTarget)
            {
                UndebugCalls.Add((LogEventName, LogTarget));
                return true;
            }
        }

        #region (private static) DeleteOnceClosed(Directory)

        /// <summary>
        /// Delete the given folder of logfiles once the logger has let go of them. Its writer
        /// opens a logfile for each entry, and what it wrote can be read before it has closed the
        /// file again - and on Windows, a file still open cannot be deleted. A moment later it can.
        /// </summary>
        /// <param name="Directory">The folder of logfiles.</param>
        private static Task DeleteOnceClosed(String Directory)

            => AsyncTestSync.WaitUntilAsync(() => {

                   try
                   {

                       if (System.IO.Directory.Exists(Directory))
                           System.IO.Directory.Delete(Directory, recursive: true);

                       return true;

                   }
                   catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                   {
                       return false;
                   }

               }, TimeSpan.FromSeconds(30), $"The logfiles in '{Directory}' stayed open.");

        #endregion


        #region Default_LogRequestAndResponse_toDisc_WritesFormattedLogEntries()

        [Test]
        public async Task Default_LogRequestAndResponse_toDisc_WritesFormattedLogEntries()
        {

            var tempDir = Path.Combine(Path.GetTempPath(), $"hermod-logger-test-{Guid.NewGuid():N}");

            try
            {

                var logger = new TestLogger(
                                 LoggingPath:    tempDir,
                                 Context:        "UnitTestCtx",
                                 LogfileCreator: (path, ctx, name) => Path.Combine(path, $"{ctx}_{name}.log")
                             );

                var expectedFile = Path.Combine(tempDir, "UnitTestCtx_PingEvent.log");

                await logger.Default_LogRequest_toDisc(
                          tempDir,
                          "UnitTestCtx",
                          "PingEvent",
                          " REQ-PAYLOAD"
                      );

                await logger.Default_LogResponse_toDisc(
                          tempDir,
                          "UnitTestCtx",
                          "PingEvent",
                          " REQ-PAYLOAD",
                          "RES-OK",
                          TimeSpan.FromMilliseconds(42)
                      );

                static String ReadSharedText(String path)
                {
                    using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                    using var reader = new StreamReader(stream);
                    return reader.ReadToEnd();
                }

                await AsyncTestSync.WaitUntilAsync(() => {
                    if (!File.Exists(expectedFile))
                        return false;
                    var text = ReadSharedText(expectedFile);
                    return text.Contains("REQ-PAYLOAD") && text.Contains("RES-OK") && text.Contains("42ms");
                }, TimeSpan.FromSeconds(5), "ALogger did not flush request and response entries to disk.");

                var content = ReadSharedText(expectedFile);

                Assert.Multiple(() => {
                    Assert.That(content, Does.Contain("UnitTestCtx/PingEvent REQ-PAYLOAD"));
                    Assert.That(content, Does.Contain("=> RES-OK in 42ms"));
                });

            }
            finally
            {
                await DeleteOnceClosed(tempDir);
            }

        }

        #endregion

        #region Default_LogRequestAndResponse_toDisc_LosesNoEntryOfTheSameLogfile()

        /// <summary>
        /// Requests and responses of one event go into one logfile. Two writers
        /// appending to it side by side overwrite each other on Linux, where an
        /// append is a seek to the end and a write, not one step: one of two
        /// lines written at the same moment is lost, or cut into the other.
        /// </summary>
        [Test]
        public async Task Default_LogRequestAndResponse_toDisc_LosesNoEntryOfTheSameLogfile()
        {

            const Int32 pairs   = 200;

            var tempDir         = Path.Combine(Path.GetTempPath(), $"hermod-logger-test-{Guid.NewGuid():N}");

            try
            {

                var logger       = new TestLogger(
                                       LoggingPath:    tempDir,
                                       Context:        "UnitTestCtx",
                                       LogfileCreator: (path, ctx, name) => Path.Combine(path, $"{ctx}_{name}.log")
                                   );

                var logfile      = Path.Combine(tempDir, "UnitTestCtx_PingEvent.log");

                for (var i = 0; i < pairs; i++)
                {
                    await logger.Default_LogRequest_toDisc (tempDir, "UnitTestCtx", "PingEvent", $" REQ-{i}");
                    await logger.Default_LogResponse_toDisc(tempDir, "UnitTestCtx", "PingEvent", $" REQ-{i}", $"RES-{i}", TimeSpan.FromMilliseconds(i));
                }

                static String[] Lines(String path)
                {
                    if (!File.Exists(path))
                        return [];
                    using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                    using var reader = new StreamReader(stream);
                    return reader.ReadToEnd().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
                }

                // Every entry has been written once there are as many lines as
                // entries; a lost one keeps the count below that until the end.
                var lines        = Lines(logfile);
                var deadline     = DateTime.UtcNow + TimeSpan.FromSeconds(10);
                while (lines.Length < 2 * pairs && DateTime.UtcNow < deadline)
                {
                    await Task.Delay(100);
                    lines = Lines(logfile);
                }

                var requests     = lines.Count(line => line.Contains(" REQ-") && !line.Contains(" => "));
                var responses    = lines.Count(line => line.Contains(" => RES-"));
                var whole        = lines.Count(line => line.StartsWith('[') && line.Contains("UnitTestCtx/PingEvent REQ-"));

                Assert.Multiple(() => {
                    Assert.That(requests,  Is.EqualTo(pairs),       "request entries");
                    Assert.That(responses, Is.EqualTo(pairs),       "response entries");
                    Assert.That(whole,     Is.EqualTo(2 * pairs),   "entries that begin with their timestamp and name");
                    Assert.That(lines,     Has.Length.EqualTo(2 * pairs));
                });

            }
            finally
            {
                await DeleteOnceClosed(tempDir);
            }

        }

        #endregion

        #region RequestAndResponseData_StoreProperties()

        [Test]
        public void RequestAndResponseData_StoreProperties()
        {

            var req = new ALogger.RequestData("/tmp", "Ctx", "Ev", "body");
            var res = new ALogger.ResponseData("/tmp", "Ctx", "Ev", "body", "resp", TimeSpan.FromMilliseconds(15));

            Assert.Multiple(() => {
                Assert.That(req.LoggingPath,  Is.EqualTo("/tmp"));
                Assert.That(req.Context,      Is.EqualTo("Ctx"));
                Assert.That(req.LogEventName, Is.EqualTo("Ev"));
                Assert.That(req.Request,      Is.EqualTo("body"));

                Assert.That(res.Response,     Is.EqualTo("resp"));
                Assert.That(res.Runtime,      Is.EqualTo(TimeSpan.FromMilliseconds(15)));
            });

        }

        #endregion

    }

}
