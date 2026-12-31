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

using System.Net;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP.Concurrent
{

    /// <summary>
    /// Tests between .NET HTTP clients and Hermod HTTP servers.
    /// </summary>
    /// <remarks>
    /// A thousand requests, many of them at once, queue up in the thread pool of the process,
    /// and whatever ran beside them waited behind them: up to ten seconds, where
    /// other tests allow a request five. So nothing runs beside them.
    /// </remarks>
    [TestFixture, NonParallelizable]
    public class DotNetHTTPClientTests : AHTTPServerTests
    {

        #region Data

        public static readonly IPPort HTTPPort = IPPort.Parse(183);

        #endregion

        #region Constructor(s)

        public DotNetHTTPClientTests()
            : base(IPPort.Zero)
        { }

        #endregion

        #region (private) POST(URL, HTTPBody)

        /// <summary>
        /// The status code and the body of the answer, or 0 and why there was none.
        /// </summary>
        private static async Task<(Int32 StatusCode, String? Body)> POST(String  URL,
                                                                         String  HTTPBody)
        {

            try
            {

                using var httpClient  = new HttpClient();
                using var response    = await httpClient.PostAsync(
                                                  URL,
                                                  new StringContent(
                                                      HTTPBody,
                                                      Encoding.UTF8,
                                                      "text/plain"
                                                  )
                                              );

                return ((Int32) response.StatusCode,
                        await response.Content.ReadAsStringAsync());

            }
            catch (Exception e)
            {
                return (0, $"{e.GetType().Name}: {e.Message}");
            }

        }

        #endregion

        #region HTTPClientTest_Concurrent_001()

        [Test]
        public async Task HTTPClientTest_Concurrent_001()
        {

            MirroredAnswers.AreAllRight(
                await MirroredAnswers.To(
                          1000,
                          number => POST($"http://127.0.0.1:{httpServer.TCPPort}/mirror/httpBody", number.ToString())
                      )
            );

        }

        #endregion

    }

}
