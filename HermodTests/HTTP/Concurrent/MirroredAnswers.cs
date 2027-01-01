/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP.Concurrent
{

    /// <summary>
    /// What came back for requests that were sent at the same time to /mirror/httpBody, where the
    /// n-th of them had the number n as its body, and is to be answered with its digits reversed.
    /// </summary>
    internal static class MirroredAnswers
    {

        /// <summary>
        /// How many requests are on their way at the same time.
        /// </summary>
        /// <remarks>
        /// Windows lets 200 connections wait at the listening socket of Kestrel, however many it
        /// asked for, and refuses the next one. Every request here has a connection of its own,
        /// and the server accepts them on the threads the requests keep busy: with a thousand at
        /// once, up to 214 of them were refused. Hermod's own server has room for them all.
        /// </remarks>
        private const Int32 AtOnce = 150;

        /// <summary>
        /// The answers to this many requests, no more than <see cref="AtOnce"/> of them at a time.
        /// </summary>
        /// <param name="Requests">The number of requests.</param>
        /// <param name="Send">Send the request with the given number.</param>
        public static async Task<(Int32 StatusCode, String? Body)[]> To(Int32                                               Requests,
                                                                        Func<Int32, Task<(Int32 StatusCode, String? Body)>>  Send)
        {

            using var places = new SemaphoreSlim(AtOnce);

            return await Task.WhenAll(
                             Enumerable.Range(0, Requests).Select(async number => {

                                 await places.WaitAsync();

                                 try
                                 {
                                     return await Send(number);
                                 }
                                 finally
                                 {
                                     places.Release();
                                 }

                             })
                         );

        }

        /// <summary>
        /// Every request was answered with 200, and with the answer to itself and not to another one.
        /// </summary>
        /// <param name="Answers">The status code and the body of each answer, or 0 and why there was none, in the order of the requests.</param>
        public static void AreAllRight(IEnumerable<(Int32 StatusCode, String? Body)> Answers)
        {

            var wrong = Answers.
                            Select((answer, number) => (Number: number, Expected: number.ToString().Reverse(), Answer: answer)).
                            Where (one              => one.Answer.StatusCode != 200 || one.Answer.Body != one.Expected).
                            Select(one              => $"{one.Number}: '{one.Expected}' expected, but was {one.Answer.StatusCode} '{one.Answer.Body}'").
                            ToArray();

            Assert.That(wrong.Length, Is.Zero, $"Requests that were not answered as they should be, the first ten of them:\n{String.Join('\n', wrong.Take(10))}\n");

        }

    }

}
