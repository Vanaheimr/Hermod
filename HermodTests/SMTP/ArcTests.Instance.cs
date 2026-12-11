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

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The instance of an ARC header field as RFC 8617 §3.9 writes it: position = 1*2DIGIT,
    /// instance = [CFWS] %s"i" [CFWS] "=" [CFWS] position. The finding A-14 of
    /// SMTPConformanceTests.
    /// </summary>
    public partial class ArcTests
    {

        [TestCase("i=1; a=rsa-sha256",    1)]
        [TestCase("i=01; a=rsa-sha256",   1)]
        [TestCase("i= 7 ; a=rsa-sha256",  7)]
        [TestCase("i=50; a=rsa-sha256",  50)]
        [TestCase("i=+1; a=rsa-sha256",   0)]
        [TestCase("i=+01; a=rsa-sha256",  0)]
        [TestCase("i=-1; a=rsa-sha256",   0)]
        [TestCase("i=001; a=rsa-sha256",  Int32.MaxValue)]
        [TestCase("i=2147483648; a=rsa-sha256", Int32.MaxValue)]
        [TestCase("i=1 2; a=rsa-sha256",  0)]
        [TestCase("i=; a=rsa-sha256",     0)]
        [Test(Description = "RFC 8617 §3.9: position = 1*2DIGIT - one or two digits are an instance, a sign, white space within or nothing is none (0), more digits an instance beyond 50 (§4.2.1)")]
        public void The_instance_is_one_or_two_digits(String Value, Int32 Instance)
        {

            Assert.That(ArcChain.InstanceOf(Value), Is.EqualTo(Instance));

        }


        [TestCase("+1",   TestName = "An ARC set whose i= is written +1 fails")]
        [TestCase("+01",  TestName = "An ARC set whose i= is written +01 fails")]
        [Description("RFC 8617 §3.9: position = 1*2DIGIT; §5.2 step 3: \"Each ARC Set MUST contain exactly one each of the three ARC header fields (AAR, AMS, and AS)\", \"If any of these conditions are not met, the Chain Validation Status is \"fail\"\" - three fields with i=+1, signed as written, are no set of instance 1")]
        public async Task An_ARC_set_whose_instance_is_no_position_fails(String Instance)

            => Assert.That(await Validate(HandSeal(Message(), 1, "none", InstanceText: Instance)), Is.EqualTo(ArcResult.Fail));


        [TestCase("1",    TestName = "An ARC set whose i= is written 1 passes")]
        [TestCase("01",   TestName = "An ARC set whose i= is written 01 passes")]
        [Description("RFC 8617 §3.9: position = 1*2DIGIT - \"01\" is the instance 1")]
        public async Task An_ARC_set_whose_instance_is_a_position_passes(String Instance)

            => Assert.That(await Validate(HandSeal(Message(), 1, "none", InstanceText: Instance)), Is.EqualTo(ArcResult.Pass));

    }

}
