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

using org.GraphDefined.Vanaheimr.Hermod.Quic;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.QUIC.Connection
{

    /// <summary>
    /// The limits among the transport parameters: what one that is left out means (RFC 9000 §18.2), and
    /// which a server that accepts 0-RTT must not lower (§7.4.1). What the connection makes of them is
    /// in <c>HTTP3/Security/ZeroRttPacketTests</c>.
    /// </summary>
    [TestFixture]
    public class RememberedLimitsTests
    {
        [Test]
        public void AParameterLeftOut_GrantsNothing()
        {
            Assert.That(TransportParameters.TryDecode([], out TransportParameters? parameters), Is.True);
            Assert.That(new[]
            {
                parameters!.InitialMaxDataValue,
                parameters.InitialMaxStreamDataBidiLocalValue,
                parameters.InitialMaxStreamDataBidiRemoteValue,
                parameters.InitialMaxStreamDataUniValue,
                parameters.InitialMaxStreamsBidiValue,
                parameters.InitialMaxStreamsUniValue,
                parameters.MaxDatagramFrameSizeValue,
            }, Is.All.Zero);
            Assert.That(parameters.ActiveConnectionIdLimitValue, Is.EqualTo(2));
            Assert.That(parameters.AckDelayExponentValue, Is.EqualTo(3));
        }

        private static IEnumerable<TestCaseData> Limits()
        {
            TestCaseData Case(string name, Action<TransportParameters, ulong> set) => new TestCaseData(name, set).SetArgDisplayNames(name);
            yield return Case("active_connection_id_limit",          (p, v) => p.ActiveConnectionIdLimitValue = v);
            yield return Case("initial_max_data",                    (p, v) => p.InitialMaxDataValue = v);
            yield return Case("initial_max_stream_data_bidi_local",  (p, v) => p.InitialMaxStreamDataBidiLocalValue = v);
            yield return Case("initial_max_stream_data_bidi_remote", (p, v) => p.InitialMaxStreamDataBidiRemoteValue = v);
            yield return Case("initial_max_stream_data_uni",         (p, v) => p.InitialMaxStreamDataUniValue = v);
            yield return Case("initial_max_streams_bidi",            (p, v) => p.InitialMaxStreamsBidiValue = v);
            yield return Case("initial_max_streams_uni",             (p, v) => p.InitialMaxStreamsUniValue = v);
            yield return Case("max_datagram_frame_size",             (p, v) => p.MaxDatagramFrameSizeValue = v);
        }

        [TestCaseSource(nameof(Limits))]
        public void ALoweredLimit_FallsShort_ARaisedOneDoesNot(string name, Action<TransportParameters, ulong> set)
        {
            TransportParameters With(ulong value)
            {
                var parameters = new TransportParameters();
                set(parameters, value);
                return parameters;
            }
            Assert.That(With(10).ShortOf(With(11)), Is.EqualTo(name));
            Assert.That(With(11).ShortOf(With(11)), Is.Null);
            Assert.That(With(12).ShortOf(With(11)), Is.Null);
        }
    }

}
